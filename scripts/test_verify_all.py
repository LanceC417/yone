#!/usr/bin/env python3
"""Failure-propagation tests for the strict verification entry.

The strict entry is only meaningful if a real failure turns it red. These
tests deliberately break one input at a time - a recorded exact-minimum
evidence file that no longer matches the tree, and a mutation baseline that no
longer matches the measured sources - and require the entry to report the
layer as failed and to exit non-zero. They never touch the checked-in
evidence: every broken input is a temporary file outside the repository.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
ENTRY = ROOT / "scripts" / "verify-all.sh"
sys.path.insert(0, str(SCRIPTS))
import q0_mutation  # noqa: E402
import q0_report  # noqa: E402

# Hermetic cargo stub for the controlled-feature layers. It records every
# invocation exactly like the earlier shell stub and, when the invocation
# selects a dedicated --test target, replays a libtest transcript derived from
# the source of that target. FAKE_JOINT_MODE selects a transcript shape so the
# dedicated-target gate can be shown to reject every way a run can look green
# without the declared tests of that target having executed.
FAKE_CARGO_STUB = r"""#!/usr/bin/env python3
# Hermetic cargo stub: records the invocation and replays a libtest transcript.
import os
import re
import sys
from pathlib import Path

TEST_ATTRIBUTE = re.compile(r"^\s*#\[(?:tokio::)?test\b")
FUNCTION_LINE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def option(args, name):
    for index, arg in enumerate(args):
        if arg == name and index + 1 < len(args):
            return args[index + 1]
    return ""


def declared(text):
    lines = text.splitlines()
    names = []
    for index, line in enumerate(lines):
        match = FUNCTION_LINE.match(line)
        if not match:
            continue
        seen = False
        disabled_without_controlled_feature = False
        cursor = index - 1
        while cursor >= 0:
            previous = lines[cursor].strip()
            if previous == "" or previous.startswith("//"):
                cursor -= 1
                continue
            if previous.startswith("#["):
                if TEST_ATTRIBUTE.match(lines[cursor]):
                    seen = True
                if previous == '#[cfg(not(feature = "controlled-egress"))]':
                    disabled_without_controlled_feature = True
                cursor -= 1
                continue
            break
        # The feature-joint layer runs with the controlled feature enabled, so
        # the default-build placeholder test is compiled out by real Cargo and
        # must not appear in the stub's replay of that invocation either.
        if seen and not disabled_without_controlled_feature:
            names.append(match.group(1))
    return names


def replay(target, names, target_dir):
    mode = os.environ.get("FAKE_JOINT_MODE", "real")
    if mode == "silent":
        return
    running = "other_" + target if mode == "substitute" else target
    sys.stdout.write(
        "     Running tests/%s.rs (%s/debug/deps/%s-0000)\n" % (running, target_dir, running)
    )
    body = []
    summary = None
    if mode in ("real", "substitute"):
        body = [("enabled::%s" % name, "ok") for name in names]
        summary = (len(names), 0, 0, 0, 0)
    elif mode == "default-disabled":
        body = [("controlled_host_joint_feature_disabled_in_default_build", "ok")]
        summary = (1, 0, 0, 0, 0)
    elif mode == "subset":
        picked = names[:-1] if len(names) > 1 else names
        body = [("enabled::%s" % name, "ok") for name in picked]
        summary = (len(picked), 0, 0, 0, 0)
    elif mode == "empty":
        summary = (0, 0, 0, 0, 0)
    elif mode == "filtered":
        summary = (0, 0, 0, 0, len(names))
    elif mode == "ignored":
        body = [("enabled::%s" % name, "ignored") for name in names]
        summary = (0, 0, len(names), 0, 0)
    elif mode == "no-summary":
        body = [("enabled::%s" % name, "ok") for name in names]
    elif mode == "foreign":
        body = [("enabled::%s" % name, "ok") for name in names]
        body.append(("enabled::never_declared_by_the_target", "ok"))
        summary = (len(body), 0, 0, 0, 0)
    else:
        raise SystemExit("unknown FAKE_JOINT_MODE %r" % mode)
    sys.stdout.write("running %d tests\n" % len(body))
    for name, status in body:
        sys.stdout.write("test %s ... %s\n" % (name, status))
    sys.stdout.write("\n")
    if summary is not None:
        passed, failed, ignored, measured, filtered = summary
        sys.stdout.write(
            "test result: ok. %d passed; %d failed; %d ignored; %d measured;"
            " %d filtered out; finished in 0.00s\n"
            % (passed, failed, ignored, measured, filtered)
        )


args = sys.argv[1:]
marker = os.environ.get("FAKE_CARGO_MARKER", "")
if marker:
    with open(marker, "a", encoding="utf-8") as handle:
        handle.write("CARGO_TARGET_DIR=%s\n" % os.environ.get("CARGO_TARGET_DIR", ""))
        handle.write("RUSTUP_TOOLCHAIN=%s\n" % os.environ.get("RUSTUP_TOOLCHAIN", ""))
        handle.write("ARGS=" + "".join(arg + "|" for arg in args) + "\n")
        handle.write("\n")

joined = " ".join(args)
token = os.environ.get("FAKE_CARGO_FAIL_TOKEN", "")
if token and token in joined:
    sys.stderr.write("fake cargo refusing %s\n" % joined)
    raise SystemExit(int(os.environ.get("FAKE_CARGO_FAIL_EXIT", "23")))

target = option(args, "--test")
if target:
    manifest = option(args, "--manifest-path")
    root = Path(manifest).resolve().parent if manifest else Path.cwd()
    names = []
    for source in sorted(root.glob("crates/*/tests/%s.rs" % target)):
        names.extend(declared(source.read_text(encoding="utf-8", errors="replace")))
    replay(target, names, os.environ.get("CARGO_TARGET_DIR", ""))

raise SystemExit(int(os.environ.get("FAKE_CARGO_EXIT", "0")))
"""

# A dedicated same-host target that really wires the controlled path; the gate
# must accept this one.
REAL_JOINT_SOURCE = """// Same-host 04+05+06 integration fixture for the dedicated-target gate.
#[cfg(feature = "controlled-egress")]
mod enabled {
    fn fixture_wiring() {
        let _ = FullEngine::with_controlled_network(spawn_controlled_loop(LoopConfig::default()));
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_zero_uplink_round_trip_host_never_writes() {}

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unix_native_zero_uplink_round_trip_host_never_writes() {}

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_bidirectional_real_loopback_round_trip() {}

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unix_native_bidirectional_real_loopback_round_trip() {}

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sustained_one_way_downlink_pressure_still_carries_uplink_reverse_progress() {}

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stuck_approval_dispositions_never_reach_peer_and_reattach_new_generation_works() {}
}
"""

# A target that compiles and passes but does not wire the controlled path.
PLACEHOLDER_JOINT_SOURCE = """// A plain placeholder target that does not wire the controlled same-host path.
#[test]
fn placeholder_target() {
    assert!(true);
}
"""

# The dedicated target replaced by a comment-only file, target name unchanged.
COMMENT_ONLY_JOINT_SOURCE = "// The dedicated target was replaced by a comment-only file.\n"


class StrictEntryTests(unittest.TestCase):
    def run_entry(self, *args: str, env_extra: dict[str, str] | None = None, timeout: int = 300):
        env = dict(os.environ)
        env.pop("YONE_MSRV_EVIDENCE_PATH", None)
        env.pop("YONE_ALLOW_EVIDENCE_OVERRIDE", None)
        env.pop("YONE_MUTATION_BASELINE_PATH", None)
        env.pop("YONE_ALLOW_BASELINE_OVERRIDE", None)
        env.update(env_extra or {})
        return subprocess.run(
            ["sh", str(ENTRY), *args],
            cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False,
        )

    def summary(self, log_dir: Path) -> dict[str, str]:
        summary = log_dir / "summary.txt"
        self.assertTrue(summary.is_file(), f"missing summary: {summary}")
        statuses = {}
        for line in summary.read_text(encoding="utf-8").splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3:
                statuses[parts[0]] = parts[1]
        return statuses

    def test_stale_exact_minimum_evidence_makes_the_entry_red(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-evidence-") as directory:
            root = Path(directory)
            evidence = json.loads((ROOT / "reports" / "msrv-1.88-execution.json").read_text(encoding="utf-8"))
            binding = evidence["source_binding"]
            if isinstance(binding.get("files"), list) and binding["files"]:
                binding["files"][0]["sha256"] = "0" * 64
            else:
                binding["sha256"] = "0" * 64
            broken = root / "stale-evidence.json"
            broken.write_text(json.dumps(evidence), encoding="utf-8")
            result = self.run_entry(
                "--only", "msrv-evidence", str(root / "logs"),
                env_extra={
                    "YONE_MSRV_EVIDENCE_PATH": str(broken),
                    "YONE_ALLOW_EVIDENCE_OVERRIDE": "1",
                },
                timeout=300,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            statuses = self.summary(root / "logs")
            self.assertIn("msrv-evidence-freshness", statuses)
            self.assertEqual(statuses["msrv-evidence-freshness"], "FAIL")

    def test_stale_mutation_baseline_makes_the_entry_red(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-mutation-") as directory:
            root = Path(directory)
            # A synthetic baseline with the right shape but a source binding that
            # cannot match the tree: the campaign must refuse it as stale.
            baseline = {
                "schema": "yone.q0.mutation-baseline.v1",
                "generated_by": "scripts/q0_mutation_baseline.py",
                "status": "measured_unmutated_baseline",
                "environment": {"rustc": "rustc 1.95.0", "cargo": "cargo 1.95.0"},
                "isolation": "synthetic fixture",
                "crates": {
                    crate: {
                        "command": f"cargo test --offline --locked -p {crate} --lib --tests --no-fail-fast",
                        "tests_passed": 1,
                        "tests_failed": 0,
                        "harnesses": [{"harness": "synthetic", "tests_passed": 1, "tests_failed": 0}],
                        "source_binding": {"algorithm": "yone.mutation-source.v1", "sha256": "0" * 64, "files": []},
                    }
                    for crate in ("yone-core", "yone-runtime", "yone-ffi")
                },
                "scope": "synthetic stale fixture",
            }
            broken = root / "stale-baseline.json"
            broken.write_text(json.dumps(baseline), encoding="utf-8")
            result = self.run_entry(
                "--only", "mutation-campaign", str(root / "logs"),
                env_extra={
                    "YONE_MUTATION_BASELINE_PATH": str(broken),
                    "YONE_ALLOW_BASELINE_OVERRIDE": "1",
                },
                timeout=600,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            statuses = self.summary(root / "logs")
            self.assertIn("mutation-campaign", statuses)
            self.assertEqual(statuses["mutation-campaign"], "FAIL")

    def test_entry_declares_every_required_layer(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        for layer in (
            "rustfmt", "clippy", "rust-tests-$DEV_TOOLCHAIN", "rust-tests-$MSRV_TOOLCHAIN",
            "feature-workspace-$toolchain", "feature-isolation-runtime-$toolchain",
            "feature-joint-$toolchain",
            "feature-isolation-transport-$toolchain", "feature-isolation-dns-$toolchain",
            "feature-isolation-packet-$toolchain", "feature-c-archive-$toolchain",
            "feature-c-host-$toolchain",
            "python-discovery", "docs", "release-consistency", "toolchain-declaration",
            "msrv-evidence-freshness", "mutation-campaign", "q0-gates", "c-host-",
            "closed-loop-named-tcp-v1", "closed-loop-full-v2",
            "ohos-sdk-contract-self-tests", "ohos-sdk-real-build-default",
            "ohos-sdk-real-build-spaced",
        ):
            self.assertIn(layer, text, f"missing layer: {layer}")

    def test_acceptance_toolchains_are_pinned_and_not_the_mutable_alias(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        self.assertIn('YONE_DEV_TOOLCHAIN:-1.95.0', text)
        self.assertIn('YONE_MSRV_TOOLCHAIN:-1.88.0', text)
        self.assertNotIn("YONE_DEV_TOOLCHAIN:-stable", text)
        self.assertNotIn("YONE_MSRV_TOOLCHAIN:-stable", text)

    def test_q0_incomplete_is_reported_without_claiming_a_pass(self) -> None:
        text = ENTRY.read_text(encoding="utf-8")
        self.assertIn("INCOMPLETE", text)
        self.assertIn("Q0 has not exited", text)

    def test_a_selection_that_matches_no_layer_is_not_a_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-nomatch-") as directory:
            result = self.run_entry("--only", "no-such-layer-exists", str(Path(directory) / "logs"))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("no layer matched", result.stdout)
            self.assertNotIn("all layers passed", result.stdout)

    def test_a_partial_selection_never_claims_a_full_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-scoped-") as directory:
            result = self.run_entry("--only", "msrv-evidence", str(Path(directory) / "logs"))
            self.assertNotIn("all layers passed", result.stdout)
            self.assertIn("scoped verification", result.stdout)

    def test_the_verification_run_never_overwrites_the_checked_in_reference(self) -> None:
        reference = ROOT / "reports" / "mutation-smoke.json"
        before = reference.read_bytes() if reference.is_file() else None
        with tempfile.TemporaryDirectory(prefix="yone-verify-reference-") as directory:
            result = self.run_entry("--only", "msrv-evidence", str(Path(directory) / "logs"))
            self.assertIn(result.returncode, (0, 1, 3), result.stdout)
        after = reference.read_bytes() if reference.is_file() else None
        self.assertEqual(before, after, "the checked-in mutation reference was modified by a verification run")

    def test_a_materially_different_fresh_report_is_reported_against_the_unchanged_reference(self) -> None:
        reference_path = ROOT / "reports" / "mutation-smoke.json"
        if not reference_path.is_file():
            self.skipTest("no checked-in mutation reference to compare against")
        reference_bytes = reference_path.read_bytes()
        with tempfile.TemporaryDirectory(prefix="yone-verify-mismatch-") as directory:
            fresh_path = Path(directory) / "mutation-smoke.json"
            report = json.loads(reference_bytes.decode("utf-8"))
            mutants = report.get("mutants", [])
            if not mutants:
                self.skipTest("the checked-in reference carries no mutant rows")
            mutants[0] = dict(mutants[0])
            mutants[0]["outcome"] = "survived" if mutants[0].get("outcome") != "survived" else "killed"
            report["mutants"] = mutants
            # Keep the fresh report internally consistent so the comparison
            # against the unchanged reference is what decides the outcome.
            report["summary"] = q0_mutation.summarize_outcomes(
                [item["outcome"] for item in mutants]
            )
            report["status"] = (
                "all_selected_mutants_killed"
                if report["summary"]["all_selected_killed"]
                else "selected_mutants_not_all_killed"
            )
            fresh_path.write_text(json.dumps(report), encoding="utf-8")
            handoff = fresh_path.parent / "mutation-handoff.json"
            handoff.write_text(
                json.dumps({
                    "schema": "yone.q0.mutation-handoff.v1",
                    "run_id": "run-fixture",
                    "artifact": fresh_path.name,
                    "artifact_sha256": hashlib.sha256(fresh_path.read_bytes()).hexdigest(),
                    "campaign_status": "passed",
                }),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {
                "YONE_MUTATION_HANDOFF": str(handoff),
                "YONE_MUTATION_RUN_ID": "run-fixture",
            }):
                gate = q0_report.mutation_smoke_gate(dict(os.environ), fresh_path)
            # A materially different fresh report must be reported, never
            # accepted because the reference is the very same file.
            self.assertEqual(gate["status"], "fail", gate)
            self.assertTrue(gate.get("reason"))
            self.assertEqual(gate.get("new_report_source"), "fresh_artifact")
            self.assertEqual(gate.get("reference_sha256"), hashlib.sha256(reference_bytes).hexdigest())
            # The comparison itself must see the material difference.
            equal, differences = q0_report.compare_mutation_reports(report, json.loads(reference_bytes))
            self.assertFalse(equal)
            self.assertTrue(differences)
        self.assertEqual(reference_path.read_bytes(), reference_bytes, "the reference must stay untouched")



    def test_a_single_q0_layer_is_counted_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-q0count-") as directory:
            log_dir = Path(directory) / "logs"
            result = self.run_entry("--only", "q0-gates", str(log_dir))
            # Without a campaign in this run there is no fresh artifact, so the
            # layer must fail instead of passing on a leftover file.
            self.assertNotEqual(result.returncode, 0, result.stdout)
            summary = log_dir / "summary.txt"
            rows = [
                line for line in summary.read_text(encoding="utf-8").splitlines()
                if line.startswith("q0-gates ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("1 layer(s) ran", result.stdout)

    def test_the_campaign_may_not_write_over_the_checked_in_reference(self) -> None:
        reference = ROOT / "reports" / "mutation-smoke.json"
        if not reference.is_file():
            self.skipTest("no checked-in mutation reference to compare against")
        before = reference.read_bytes()
        with tempfile.TemporaryDirectory(prefix="yone-verify-alias-") as directory:
            log_dir = Path(directory) / "logs"
            log_dir.mkdir(parents=True)
            (log_dir / "mutation-smoke.json").symlink_to(reference)
            result = self.run_entry("--only", "mutation-campaign", str(log_dir))
            self.assertNotEqual(result.returncode, 0, result.stdout)
            summary = log_dir / "summary.txt"
            rows = [
                line for line in summary.read_text(encoding="utf-8").splitlines()
                if line.startswith("mutation-campaign ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("FAIL", rows[0])
        self.assertEqual(reference.read_bytes(), before, "the checked-in reference must stay untouched")

    def test_overlapping_entries_do_not_share_log_directory_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-concurrent-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_cargo = bin_dir / "cargo"
            fake_cargo.write_text("#!/bin/sh\nsleep 1.5\nexit 0\n", encoding="utf-8")
            fake_cargo.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            first = subprocess.Popen(
                ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True,
            )
            try:
                marker = log_dir / "run-start"
                deadline = time.time() + 5
                while not marker.is_file() and time.time() < deadline:
                    time.sleep(0.02)
                self.assertTrue(marker.is_file(), "first entry did not start")
                lock = log_dir / ".verify-all.lock"
                self.assertTrue(lock.is_symlink(), "first entry did not hold the log lock")
                marker_before = marker.read_bytes()
                summary_before = (log_dir / "summary.txt").read_bytes()
                second = self.run_entry(
                    "--only", "rustfmt", str(log_dir),
                    env_extra={"PATH": env["PATH"]}, timeout=30,
                )
                self.assertNotEqual(second.returncode, 0, second.stdout)
                self.assertIn("already writing", second.stdout)
                self.assertEqual(marker.read_bytes(), marker_before)
                self.assertEqual((log_dir / "summary.txt").read_bytes(), summary_before)
            finally:
                output, _ = first.communicate(timeout=30)
            self.assertEqual(first.returncode, 0, output)
            rows = [
                line for line in (log_dir / "summary.txt").read_text(encoding="utf-8").splitlines()
                if line.startswith("rustfmt ")
            ]
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("PASS", rows[0])
            self.assertFalse((log_dir / ".verify-all.lock").exists())

    def _failing_fake_cargo_env(self, root: Path) -> tuple[dict[str, str], Path]:
        bin_dir = root / "bin"
        bin_dir.mkdir()
        marker = root / "cargo-was-dispatched"
        fake_cargo = bin_dir / "cargo"
        fake_cargo.write_text(
            '#!/bin/sh\nprintf "dispatched\\n" >> "$FAKE_CARGO_MARKER"\nexit 0\n',
            encoding="utf-8",
        )
        fake_cargo.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_CARGO_MARKER"] = str(marker)
        return env, marker

    def _dead_pid(self) -> int:
        process = subprocess.Popen(["sh", "-c", "exit 0"])
        process.wait(timeout=10)
        return process.pid

    def _feature_fake_env(self, root: Path, *, rustup_exit: int = 0) -> tuple[dict[str, str], Path]:
        """Build hermetic cargo/rustup stubs for the controlled-feature layers."""
        bin_dir = root / "bin"
        bin_dir.mkdir(exist_ok=True)
        marker = root / "feature-cargo.log"
        fake_rustup = bin_dir / "rustup"
        fake_rustup.write_text(f"#!/bin/sh\nexit {rustup_exit}\n", encoding="utf-8")
        fake_rustup.chmod(0o755)
        fake_cargo = bin_dir / "cargo"
        fake_cargo.write_text(FAKE_CARGO_STUB, encoding="utf-8")
        fake_cargo.chmod(0o755)
        env = dict(os.environ)
        env.pop("CARGO_TARGET_DIR", None)
        env.pop("RUSTUP_TOOLCHAIN", None)
        env.pop("FAKE_CARGO_FAIL_TOKEN", None)
        env.pop("FAKE_CARGO_EXIT", None)
        env.pop("FAKE_JOINT_MODE", None)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_CARGO_MARKER"] = str(marker)
        return env, marker

    def _feature_invocations(self, marker: Path) -> list[dict[str, object]]:
        if not marker.is_file():
            return []
        records = []
        for block in marker.read_text(encoding="utf-8").strip().split("\n\n"):
            if not block.strip():
                continue
            fields = dict(line.split("=", 1) for line in block.splitlines())
            raw_args = str(fields.get("ARGS", ""))
            records.append({
                "target": fields.get("CARGO_TARGET_DIR", ""),
                "rustup_toolchain": fields.get("RUSTUP_TOOLCHAIN", ""),
                "args": [arg for arg in raw_args.split("|") if arg],
            })
        return records

    def test_feature_workspace_runs_both_pinned_toolchains_in_independent_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-workspace-") as directory:
            root = Path(directory)
            feature_root = root / "feature-targets"
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(feature_root)
            result = self.run_entry(
                "--only", "feature-workspace", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "feature-workspace-1.95.0": "PASS",
                "feature-workspace-1.88.0": "PASS",
            })
            invocations = self._feature_invocations(marker)
            self.assertEqual(len(invocations), 2, invocations)
            targets = {}
            for record in invocations:
                args = record["args"]
                toolchain = args[0].lstrip("+")
                targets[toolchain] = record["target"]
                self.assertIn(toolchain, ("1.95.0", "1.88.0"))
                self.assertIn("test", args)
                self.assertIn("--workspace", args)
                features_index = args.index("--features")
                self.assertEqual(
                    args[features_index + 1],
                    "yone-runtime/controlled-egress,yone-packet/controlled-nonblocking",
                )
                for required in ("--locked", "--offline", "--no-fail-fast", "--manifest-path"):
                    self.assertIn(required, args)
                self.assertEqual(record["rustup_toolchain"], "")
                self.assertEqual(record["target"], str(feature_root / toolchain))
            self.assertEqual(set(targets), {"1.95.0", "1.88.0"})
            self.assertNotEqual(targets["1.95.0"], targets["1.88.0"])
            self.assertNotIn(str(ROOT / "target"), targets.values())
            self.assertTrue(feature_root.is_dir(), "feature target root was not created")

    def test_feature_joint_runs_dedicated_same_host_target_in_both_feature_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-joint-") as directory:
            root = Path(directory)
            feature_root = root / "feature-targets"
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(feature_root)
            result = self.run_entry(
                "--only", "feature-joint", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "feature-joint-1.95.0": "PASS",
                "feature-joint-1.88.0": "PASS",
            })
            invocations = self._feature_invocations(marker)
            self.assertEqual(len(invocations), 2, invocations)
            for record in invocations:
                args = record["args"]
                toolchain = args[0].lstrip("+")
                self.assertIn(toolchain, ("1.95.0", "1.88.0"))
                self.assertIn("test", args)
                self.assertIn("--workspace", args)
                features_index = args.index("--features")
                self.assertEqual(
                    args[features_index + 1],
                    "yone-runtime/controlled-egress,yone-packet/controlled-nonblocking",
                )
                test_index = args.index("--test")
                self.assertEqual(args[test_index + 1], "controlled_host_joint")
                self.assertEqual(args.count("--test"), 1)
                for required in ("--locked", "--offline", "--no-fail-fast", "--manifest-path"):
                    self.assertIn(required, args)
                self.assertEqual(record["target"], str(feature_root / toolchain))

    def test_feature_joint_failure_is_propagated_nonzero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-joint-fail-") as directory:
            root = Path(directory)
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(root / "feature-targets")
            env["FAKE_CARGO_FAIL_TOKEN"] = "1.88.0 test"
            result = self.run_entry(
                "--only", "feature-joint", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("FAILED", result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "feature-joint-1.95.0": "PASS",
                "feature-joint-1.88.0": "FAIL",
            })
            self.assertIn("exit=23", result.stdout)
            self.assertEqual(len(self._feature_invocations(marker)), 2)
            log = (root / "logs" / "feature-joint-1.88.0.log").read_text(encoding="utf-8")
            self.assertIn("fake cargo refusing", log)
            self.assertIn("controlled_host_joint", log)

    def test_default_rust_test_layers_remain_without_features(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-default-rust-") as directory:
            root = Path(directory)
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(root / "feature-targets")
            result = self.run_entry(
                "--only", "rust-tests-", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "rust-tests-1.95.0": "PASS",
                "rust-tests-1.88.0": "PASS",
            })
            invocations = self._feature_invocations(marker)
            self.assertEqual(len(invocations), 2, invocations)
            for record in invocations:
                args = record["args"]
                self.assertIn("test", args)
                self.assertIn("--workspace", args)
                self.assertIn("--no-fail-fast", args)
                self.assertNotIn("--features", args)
                self.assertIn(record["rustup_toolchain"], ("1.95.0", "1.88.0"))
                self.assertEqual(record["target"], str(ROOT / "target"))

    def test_feature_package_isolation_uses_direct_package_features_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-isolation-") as directory:
            root = Path(directory)
            feature_root = root / "feature-targets"
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(feature_root)
            result = self.run_entry(
                "--only", "feature-isolation", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            expected_packages = {
                "yone-runtime": "controlled-egress",
                "yone-transport": "controlled-egress",
                "yone-dns": "controlled-egress",
                "yone-packet": "controlled-nonblocking",
            }
            expected_layers = {
                f"feature-isolation-{name}-{toolchain}": "PASS"
                for name in ("runtime", "transport", "dns", "packet")
                for toolchain in ("1.95.0", "1.88.0")
            }
            self.assertEqual(self.summary(root / "logs"), expected_layers)
            invocations = self._feature_invocations(marker)
            self.assertEqual(len(invocations), 8, invocations)
            seen = set()
            for record in invocations:
                args = record["args"]
                toolchain = args[0].lstrip("+")
                package = args[args.index("-p") + 1]
                feature = args[args.index("--features") + 1]
                self.assertIn("test", args)
                self.assertNotIn("--workspace", args)
                self.assertIn("--locked", args)
                self.assertIn("--offline", args)
                self.assertIn("--no-fail-fast", args)
                self.assertEqual(feature, expected_packages[package])
                self.assertEqual(record["target"], str(feature_root / toolchain))
                seen.add((toolchain, package))
            self.assertEqual(
                seen,
                {(toolchain, package) for toolchain in ("1.95.0", "1.88.0") for package in expected_packages},
            )

    def test_feature_failure_is_propagated_even_after_a_passing_layer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-fail-") as directory:
            root = Path(directory)
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(root / "feature-targets")
            env["FAKE_CARGO_FAIL_TOKEN"] = "+1.88.0"
            result = self.run_entry(
                "--only", "feature-workspace", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "feature-workspace-1.95.0": "PASS",
                "feature-workspace-1.88.0": "FAIL",
            })
            self.assertEqual(len(self._feature_invocations(marker)), 2)
            failed_log = root / "logs" / "feature-workspace-1.88.0.log"
            self.assertTrue(failed_log.is_file())
            self.assertIn("fake cargo refusing", failed_log.read_text(encoding="utf-8"))
            self.assertIn("exit=23", (root / "logs" / "summary.txt").read_text(encoding="utf-8"))
            self.assertIn("verify-all: FAILED", result.stdout)

    def test_missing_pinned_toolchain_is_unverified_and_dispatches_no_cargo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-missing-") as directory:
            root = Path(directory)
            env, marker = self._feature_fake_env(root, rustup_exit=1)
            env["YONE_FEATURE_TARGET_ROOT"] = str(root / "feature-targets")
            result = self.run_entry(
                "--only", "feature-workspace", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 3, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {
                "feature-workspace-1.95.0": "UNVERIFIED",
                "feature-workspace-1.88.0": "UNVERIFIED",
            })
            self.assertFalse(marker.exists(), "missing toolchain must not dispatch cargo")

    def test_feature_c_archive_builds_with_both_features_in_feature_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-c-archive-") as directory:
            root = Path(directory)
            feature_root = root / "feature-targets"
            env, marker = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(feature_root)
            result = self.run_entry(
                "--only", "feature-c-archive-1.95.0", str(root / "logs"), env_extra=env, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(self.summary(root / "logs"), {"feature-c-archive-1.95.0": "PASS"})
            invocations = self._feature_invocations(marker)
            self.assertEqual(len(invocations), 1, invocations)
            args = invocations[0]["args"]
            self.assertEqual(args[0], "+1.95.0")
            self.assertIn("build", args)
            self.assertIn("--workspace", args)
            self.assertIn("--lib", args)
            self.assertEqual(
                args[args.index("--features") + 1],
                "yone-runtime/controlled-egress,yone-packet/controlled-nonblocking",
            )
            self.assertEqual(invocations[0]["target"], str(feature_root / "1.95.0"))

    def test_feature_c_host_consumer_success_and_failure_are_propagated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-feature-c-host-") as directory:
            root = Path(directory)
            feature_root = root / "feature-targets"
            env, _ = self._feature_fake_env(root)
            env["YONE_FEATURE_TARGET_ROOT"] = str(feature_root)
            if sys.platform != "darwin":
                result = self.run_entry(
                    "--only", "feature-c-host-1.95.0", str(root / "logs-missing"),
                    env_extra=env, timeout=30,
                )
                self.assertEqual(result.returncode, 3, result.stdout)
                self.assertEqual(self.summary(root / "logs-missing"), {"feature-c-host-1.95.0": "UNVERIFIED"})
                return
            missing = self.run_entry(
                "--only", "feature-c-host-1.95.0", str(root / "logs-missing"),
                env_extra=env, timeout=30,
            )
            self.assertEqual(missing.returncode, 1, missing.stdout)
            self.assertEqual(self.summary(root / "logs-missing"), {"feature-c-host-1.95.0": "FAIL"})
            self.assertIn("missing", (root / "logs-missing" / "feature-c-host-1.95.0.log").read_text(encoding="utf-8"))

            target = feature_root / "1.95.0"
            (target / "debug").mkdir(parents=True)
            (target / "debug" / "libyone_ffi.a").write_bytes(b"synthetic archive")
            fake_cc = root / "bin" / "cc"
            fake_cc.write_text(
                "#!/bin/sh\n"
                "out=\"\"\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  if [ \"$1\" = \"-o\" ]; then shift; out=$1; fi\n"
                "  shift\n"
                "done\n"
                "[ -n \"$out\" ] || exit 2\n"
                "printf '#!/bin/sh\\nexit 0\\n' > \"$out\"\n"
                "chmod +x \"$out\"\n",
                encoding="utf-8",
            )
            fake_cc.chmod(0o755)
            env["CC"] = str(fake_cc)
            passed = self.run_entry(
                "--only", "feature-c-host-1.95.0", str(root / "logs-pass"),
                env_extra=env, timeout=30,
            )
            self.assertEqual(passed.returncode, 0, passed.stdout)
            self.assertEqual(self.summary(root / "logs-pass"), {"feature-c-host-1.95.0": "PASS"})
            c_log = (root / "logs-pass" / "feature-c-host-1.95.0.log").read_text(encoding="utf-8")
            self.assertIn(str(target / "debug" / "libyone_ffi.a"), c_log)

    def _seed_stale_lock_dir(self, log_dir: Path, pid: int) -> dict[Path, bytes]:
        log_dir.mkdir(parents=True)
        preserved = {
            log_dir / "summary.txt": b"rustfmt PASS preserved-summary\n",
            log_dir / "run-start": b"preserved-run-start\n",
            log_dir / "preserved-evidence.json": b'{"preserved": true}\n',
        }
        for path, content in preserved.items():
            path.write_bytes(content)
        (log_dir / ".verify-all.lock").symlink_to(str(pid))
        return preserved

    def test_stale_lock_is_refused_and_preserves_existing_records(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-stale-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            env, dispatched = self._failing_fake_cargo_env(root)
            dead_pid = self._dead_pid()
            preserved = self._seed_stale_lock_dir(log_dir, dead_pid)
            result = self.run_entry("--only", "rustfmt", str(log_dir), env_extra=env, timeout=30)
            self.assertEqual(result.returncode, 4, result.stdout)
            self.assertIn("stale lock", result.stdout)
            self.assertIn("new independent log directory", result.stdout)
            for path, content in preserved.items():
                self.assertEqual(path.read_bytes(), content, f"record changed: {path.name}")
            lock = log_dir / ".verify-all.lock"
            self.assertEqual(lock.readlink(), Path(str(dead_pid)))
            self.assertFalse(dispatched.exists(), "a refused entry must not dispatch any checks")

            # A fresh independent directory remains a real successful control.
            fresh_dir = root / "fresh-logs"
            success = self.run_entry("--only", "rustfmt", str(fresh_dir), env_extra=env, timeout=30)
            self.assertEqual(success.returncode, 0, success.stdout)
            rows = (fresh_dir / "summary.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(rows), 1, rows)
            self.assertIn("rustfmt PASS", rows[0])
            self.assertFalse((fresh_dir / ".verify-all.lock").exists())

    def test_two_simultaneous_contenders_refuse_a_stale_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-contend-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            env, dispatched = self._failing_fake_cargo_env(root)
            dead_pid = self._dead_pid()
            preserved = self._seed_stale_lock_dir(log_dir, dead_pid)
            contenders = [
                subprocess.Popen(
                    ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                    cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True,
                )
                for _ in range(2)
            ]
            outputs = []
            try:
                for process in contenders:
                    output, _ = process.communicate(timeout=30)
                    outputs.append(output)
            finally:
                for process in contenders:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            for process, output in zip(contenders, outputs):
                self.assertEqual(process.returncode, 4, output)
                self.assertIn("stale lock", output)
                self.assertIn("new independent log directory", output)
            for path, content in preserved.items():
                self.assertEqual(path.read_bytes(), content, f"record changed: {path.name}")
            self.assertEqual((log_dir / ".verify-all.lock").readlink(), Path(str(dead_pid)))
            self.assertFalse(dispatched.exists(), "neither contender may dispatch any checks")

    def test_signal_releases_only_the_owners_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-signal-") as directory:
            root = Path(directory)
            log_dir = root / "logs"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_cargo = bin_dir / "cargo"
            fake_cargo.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
            fake_cargo.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            process = subprocess.Popen(
                ["sh", str(ENTRY), "--only", "rustfmt", str(log_dir)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, start_new_session=True,
            )
            try:
                lock = log_dir / ".verify-all.lock"
                deadline = time.time() + 5
                while (not lock.is_symlink() or not (log_dir / "run-start").is_file()) and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(lock.readlink(), Path(str(process.pid)))
                os.killpg(process.pid, signal.SIGTERM)
                output, _ = process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            self.assertNotEqual(process.returncode, 0, output)
            self.assertFalse(lock.exists(), f"owner signal did not release lock: {output}")
            if (log_dir / "summary.txt").exists():
                self.assertNotIn("rustfmt PASS", (log_dir / "summary.txt").read_text(encoding="utf-8"))



class DedicatedTargetGateTests(unittest.TestCase):
    """A dedicated-target layer must prove that the declared tests really ran."""

    def _stub_env(self, root: Path, *, mode: str = "real") -> dict[str, str]:
        bin_dir = root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        fake_rustup = bin_dir / "rustup"
        fake_rustup.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_rustup.chmod(0o755)
        fake_cargo = bin_dir / "cargo"
        fake_cargo.write_text(FAKE_CARGO_STUB, encoding="utf-8")
        fake_cargo.chmod(0o755)
        env = dict(os.environ)
        for name in (
            "CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN", "FAKE_CARGO_FAIL_TOKEN",
            "FAKE_CARGO_EXIT", "FAKE_JOINT_MODE", "YONE_FEATURE_JOINT_TARGET",
            "YONE_MSRV_EVIDENCE_PATH", "YONE_ALLOW_EVIDENCE_OVERRIDE",
            "YONE_MUTATION_BASELINE_PATH", "YONE_ALLOW_BASELINE_OVERRIDE",
        ):
            env.pop(name, None)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_CARGO_MARKER"] = str(root / "feature-cargo.log")
        env["FAKE_JOINT_MODE"] = mode
        env["YONE_FEATURE_TARGET_ROOT"] = str(root / "feature-targets")
        return env

    def _entry_root(self, root: Path, source: str) -> Path:
        scripts = root / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        entry = scripts / "verify-all.sh"
        entry.write_text(ENTRY.read_text(encoding="utf-8"), encoding="utf-8")
        entry.chmod(0o755)
        (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
        tests = root / "crates" / "yone-runtime" / "tests"
        tests.mkdir(parents=True, exist_ok=True)
        (tests / "controlled_host_joint.rs").write_text(source, encoding="utf-8")
        return entry

    def _run(self, root: Path, source: str, *, mode: str = "real"):
        entry = self._entry_root(root, source)
        env = self._stub_env(root, mode=mode)
        log_dir = root / "logs"
        result = subprocess.run(
            ["sh", str(entry), "--only", "feature-joint", str(log_dir)],
            cwd=str(root), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
        )
        statuses = {}
        summary = log_dir / "summary.txt"
        if summary.is_file():
            for line in summary.read_text(encoding="utf-8").splitlines():
                parts = line.split(" ", 2)
                if len(parts) == 3:
                    statuses[parts[0]] = parts[1]
        return result, statuses, log_dir

    def _assert_rejected(self, source: str, *, mode: str = "real", reason: str) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-dedicated-") as directory:
            root = Path(directory)
            result, statuses, _log_dir = self._run(root, source, mode=mode)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(statuses, {
                "feature-joint-1.95.0": "FAIL",
                "feature-joint-1.88.0": "FAIL",
            }, result.stdout)
            self.assertIn("dedicated target evidence rejected", result.stdout)
            self.assertIn(reason, result.stdout)

    def test_real_dedicated_target_with_its_declared_tests_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="yone-verify-dedicated-ok-") as directory:
            root = Path(directory)
            result, statuses, _log_dir = self._run(root, REAL_JOINT_SOURCE)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(statuses, {
                "feature-joint-1.95.0": "PASS",
                "feature-joint-1.88.0": "PASS",
            }, result.stdout)

    def test_comment_only_dedicated_target_is_rejected(self) -> None:
        self._assert_rejected(COMMENT_ONLY_JOINT_SOURCE, reason="declares no test")

    def test_placeholder_target_without_controlled_wiring_is_rejected(self) -> None:
        self._assert_rejected(
            PLACEHOLDER_JOINT_SOURCE,
            reason="does not wire the controlled same-host path",
        )

    def test_fully_filtered_run_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="filtered",
            reason="filtered out instead of executed",
        )

    def test_fully_ignored_run_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="ignored",
            reason="ignored instead of executed",
        )

    def test_missing_result_summary_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="no-summary",
            reason="the log carries no test result summary",
        )

    def test_substituted_target_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="substitute",
            reason="never ran in this log",
        )

    def test_silent_run_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="silent",
            reason="never ran in this log",
        )

    def test_tests_not_declared_by_the_target_are_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="foreign",
            reason="is not declared by the dedicated target source",
        )

    def test_renamed_feature_cfg_leaving_only_the_default_placeholder_is_rejected(self) -> None:
        renamed = REAL_JOINT_SOURCE.replace(
            'feature = "controlled-egress"', 'feature = "test-audit-disabled"'
        ) + (
            '\n#[cfg(not(feature = "controlled-egress"))]\n'
            '#[test]\nfn controlled_host_joint_feature_disabled_in_default_build() {}\n'
        )
        self._assert_rejected(
            renamed, mode="default-disabled",
            reason="does not gate its enabled module on the controlled-egress feature",
        )

    def test_subset_of_required_controlled_tests_is_rejected(self) -> None:
        self._assert_rejected(
            REAL_JOINT_SOURCE, mode="subset",
            reason="did not execute the required controlled tests",
        )

if __name__ == "__main__":
    unittest.main()
