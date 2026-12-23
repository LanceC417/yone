#!/usr/bin/env python3
"""Offline behavioral tests for the public s5_named_demo.sh publish guard.

No Rust or C build is performed here. Each behavioral test copies the checked-in
shell wrapper into a temporary repository, provides scripted cargo/sh/cc tools on
PATH, and executes the real wrapper and its embedded Python sanitizer. Synthetic
output stands in for compiler/host logs so redaction and fail-closed publishing
can be observed without printing any unredacted fixture.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
import weakref

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "s5_named_demo.sh"
RUNNER_REL = Path("crates/yone-ffi/tests/c_host/run_s5_named.sh")

# Synthetic fixtures used by the public C/Rust loopback tests. They are not
# credentials for any service. All derived Basic values and all cross-family
# pairs are also included in the leak checks.
USERS = ["s5-u-http-SENTINEL-7a91", "s5-u-socks-SENTINEL-b83e"]
PASSWORDS = [
    "s5-p-http-SECRET-4d2c8e",
    "s5-p-socks-SECRET-95fa10",
    "s5-p-wrong-DO-NOT-LEAK-63b7",
    "s5-p-socks-wrong-SECRET-c0de1a",
]


def b64(text: str) -> str:
    return base64.b64encode(text.encode("ascii")).decode("ascii")


def secret_tokens() -> list[str]:
    tokens = list(USERS + PASSWORDS)
    for user in USERS:
        for password in PASSWORDS:
            joined = user + ":" + password
            tokens.extend([joined, b64(joined)])
    return tokens


MOCK_CARGO = r"""#!/bin/sh
printf 'cargo args=%s\n' "$*" >> "$MOCK_EVENT_LOG"
printf 'cargo target=%s offline=%s net_offline=%s\n' "${CARGO_TARGET_DIR-}" "${CARGO_NET_OFFLINE-}" "${CARGO_NET_OFFLINE-}" >> "$MOCK_EVENT_LOG"
case "$*" in
    "build --locked --offline -p yone-ffi --lib")
        if [ -n "${MOCK_BUILD_OUTPUT_FILE:-}" ]; then cat "$MOCK_BUILD_OUTPUT_FILE"; fi
        exit "${MOCK_BUILD_EXIT:-0}"
        ;;
    "test --locked --offline -p yone-ffi --test s5_named_ffi -- --nocapture")
        if [ -n "${MOCK_TEST_OUTPUT_FILE:-}" ]; then cat "$MOCK_TEST_OUTPUT_FILE"; fi
        if [ "${MOCK_RUST_MARKER:-present}" = "present" ]; then
            printf '%s\n' 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'
        fi
        exit "${MOCK_TEST_EXIT:-0}"
        ;;
    *)
        printf 'mock cargo received unexpected arguments: %s\n' "$*" >&2
        exit 90
        ;;
esac
"""

MOCK_SH = r"""#!/bin/sh
if [ "$#" -ne 2 ] || [ "$1" != "$MOCK_EXPECTED_RUNNER" ]; then
    printf 'mock sh received unexpected arguments\n' >&2
    exit 91
fi
printf 'sh args=%s target=%s keep_build=%s\n' "$*" "${CARGO_TARGET_DIR-}" "${S5_C_HOST_KEEP_BUILD_DIR-}" >> "$MOCK_EVENT_LOG"
if [ -n "${MOCK_STAGE3_OUTPUT_FILE:-}" ]; then cat "$MOCK_STAGE3_OUTPUT_FILE"; fi
if [ "${MOCK_C_MARKER:-present}" = "present" ]; then
    printf '%s\n' 's5_named_contract: 202 checks, 0 failures'
fi
exit "${MOCK_STAGE3_EXIT:-0}"
"""

MOCK_CC = r"""#!/bin/sh
printf 'mock cc must not be executed by a mocked demo: %s\n' "$*" >&2
exit 92
"""

MOCK_BROKEN_PYTHON = r"""#!/bin/sh
printf 'broken sanitizer invoked\n' >> "$MOCK_EVENT_LOG"
exit 42
"""


def write_fixture(path: Path, lines: list[str]) -> Path:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def write_exact(path: Path, text: str) -> None:
    # Path.write_text only gained the newline argument in Python 3.10;
    # this suite also runs under the declared Python 3.9 floor.
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


class DemoHarness:
    """A disposable repository with scripted build tools, owned by one test."""

    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="yone-s5-demo-selftest-")
        self._finalizer = weakref.finalize(self, self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.repo = self.root / "repo"
        self.target = self.root / "isolated-target"
        self.log_dir = self.root / "demo-log"
        self.fixtures = self.root / "fixtures"
        self.mock_bin = self.root / "mock-bin"
        self.events = self.root / "events.log"
        for directory in (
            self.repo / "scripts",
            self.repo / "crates/yone-ffi/tests/c_host",
            self.repo / "crates/yone-ffi/include",
            self.fixtures,
            self.mock_bin,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self.script = self.repo / "scripts/s5_named_demo.sh"
        shutil.copy2(SCRIPT, self.script)
        self.script.chmod(0o755)
        # Presence is checked by the wrapper; these stand-ins are never run.
        for relative in (
            "crates/yone-ffi/tests/c_host/s5_named_contract.c",
            RUNNER_REL,
            "crates/yone-ffi/include/yone.h",
        ):
            (self.repo / relative).write_text("fixture placeholder\n", encoding="utf-8")
        for name, body in (("cargo", MOCK_CARGO), ("sh", MOCK_SH), ("cc", MOCK_CC)):
            tool = self.mock_bin / name
            write_exact(tool, body)
            tool.chmod(0o755)
        self.env = os.environ.copy()
        for name in list(self.env):
            if name.startswith("MOCK_") or name.startswith("YONE_S5_"):
                del self.env[name]
        self.env["PATH"] = str(self.mock_bin) + os.pathsep + self.env.get("PATH", "")
        self.env["YONE_S5_CARGO_TARGET_DIR"] = str(self.target)
        self.env["YONE_S5_DEMO_LOG_DIR"] = str(self.log_dir)
        self.env["MOCK_EVENT_LOG"] = str(self.events)
        self.env["MOCK_EXPECTED_RUNNER"] = str(self.repo / RUNNER_REL)

    @property
    def public_log(self) -> Path:
        return self.log_dir / "public-transcript.log"

    def fixture(self, name: str, lines: list[str]) -> str:
        return str(write_fixture(self.fixtures / name, lines))

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/bash", str(self.script)],
            cwd=str(self.repo), env=self.env | env, text=True, encoding="utf-8",
            errors="replace", capture_output=True, timeout=30, check=False,
        )

    def event_lines(self) -> list[str]:
        return self.events.read_text(encoding="utf-8").splitlines() if self.events.exists() else []

    def log_names(self) -> list[str]:
        return sorted(path.name for path in self.log_dir.iterdir()) if self.log_dir.exists() else []

    def assert_no_temporary_logs(self, case: unittest.TestCase) -> None:
        if self.log_dir.exists():
            leftovers = [name for name in self.log_names() if name != "public-transcript.log"]
            case.assertEqual(leftovers, ["c-host-build"], "raw/sanitized temporary logs must be removed")


def success_lines(harness: DemoHarness, stage: str) -> list[str]:
    """Safe synthetic diagnostics that deliberately contain redaction material."""
    good_http = b64(USERS[0] + ":" + PASSWORDS[0])
    generic_basic = b64("disposable-fixture:not-a-real-credential")
    if stage == "build":
        return [
            "fixture build stdout: Finished dev profile",
            f"fixture compiler path {harness.repo}/crates/yone-ffi/src/lib.rs",
            f"fixture archive path {harness.target}/debug/libyone_ffi.a",
            "fixture local home /Users/demo-account-zw9/.cargo/registry/cache/fixture.crate",
            "fixture toolchain /opt/homebrew/Cellar/rust/1.95.0/bin/rustc and /Library/Developer/CommandLineTools/usr/bin/cc",
            "fixture temp /private/tmp/yone-evidence-4a2f/build.log",
            f"fixture Proxy-Authorization: Basic {good_http}",
            f"fixture JSON-like username={{\"username\":\"{USERS[0]}\",\"password\":\"{PASSWORDS[0]}\"}}",
        ]
    if stage == "test":
        joined = [u + ":" + p for u in USERS for p in PASSWORDS]
        return [
            "fixture rust stdout: running 3 exported-ABI named outbound tests",
            f"fixture test binary {harness.target}/debug/deps/s5_named_ffi-fixture",
            f"fixture separate values {' '.join(USERS + PASSWORDS)}",
            "fixture all user:pass pairs " + " ; ".join(joined),
            f"fixture generic Basic header Authorization: Basic {generic_basic}",
            "fixture generic password: password: disposable-hobbit-9",
            "fixture generic sentinels s5-u-http-SENTINEL-deadbeef and s5-p-socks-DO-NOT-LEAK-1234",
            "fixture progress \x1b[32mgreen\x1b[0m\rcontinued",
        ]
    return [
        "fixture C host stdout: s5_named_contract: 202 checks, 0 failures",
        f"fixture C build dir {harness.log_dir}/c-host-build/s5_named_contract",
        f"fixture SOCKS credentials {USERS[1]} and {PASSWORDS[1]} and wrong {PASSWORDS[3]}",
        "fixture benign: all endpoints stayed on loopback",
    ]


class StaticContract(unittest.TestCase):
    def test_checked_in_wrapper_syntax_and_publication_invariants(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        syntax = subprocess.run(["/bin/bash", "-n", str(SCRIPT)], text=True, capture_output=True, check=False)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertTrue(os.access(SCRIPT, os.X_OK), "public demo script should remain executable")
        required = [
            "set -uo pipefail",
            "CARGO_NET_OFFLINE=true",
            "cargo build --locked --offline -p yone-ffi --lib",
            "cargo test --locked --offline -p yone-ffi --test s5_named_ffi -- --nocapture",
            "S5_C_HOST_KEEP_BUILD_DIR",
            "python3 -B -",
            "public transcript audit failed; no transcript was published",
            "trap 'rm -f \"$raw_log\" \"$sanitized_tmp\"' EXIT HUP INT TERM",
            "chmod 644 \"$sanitized_tmp\"",
        ]
        for fragment in required:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, source)
        self.assertNotIn("cargo install", source)
        self.assertNotIn("curl ", source)
        self.assertNotIn("wget ", source)


class PublishGuardTests(unittest.TestCase):
    def test_success_publishes_only_sanitized_transcript_and_cleans_raw(self) -> None:
        h = DemoHarness()
        env = {
            "MOCK_BUILD_OUTPUT_FILE": h.fixture("build.log", success_lines(h, "build")),
            "MOCK_TEST_OUTPUT_FILE": h.fixture("test.log", success_lines(h, "test")),
            "MOCK_STAGE3_OUTPUT_FILE": h.fixture("stage3.log", success_lines(h, "stage3")),
        }
        result = h.run(**env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("audit failed", result.stderr)
        self.assertEqual(h.log_names(), ["c-host-build", "public-transcript.log"])
        h.assert_no_temporary_logs(self)
        self.assertEqual(stat.S_IMODE(h.log_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(h.public_log.stat().st_mode), 0o644)
        public = h.public_log.read_text(encoding="utf-8")
        # The wrapper prints the sanitized transcript, never raw diagnostics.
        self.assertIn(public, result.stdout)
        self.assertIn("s5_named_demo: public transcript saved to", result.stdout)

        for token in secret_tokens():
            with self.subTest(leaked_token=token):
                self.assertNotIn(token, public)
                self.assertNotIn(token, result.stdout)
                self.assertNotIn(token, result.stderr)

        # Concrete candidate roots and the fixture account are removed; useful
        # non-secret output and the fixed pass markers survive.
        self.assertIn("<repo>/crates/yone-ffi/src/lib.rs", public)
        self.assertIn("<isolated-target>/debug/libyone_ffi.a", public)
        self.assertIn("<isolated-target>/debug/deps/s5_named_ffi-fixture", public)
        self.assertIn("<demo-log>/c-host-build/s5_named_contract", public)
        self.assertIn("~/.cargo/registry/cache/fixture.crate", public)
        self.assertNotIn("demo-account-zw9", public)
        self.assertNotIn("/Users/", public)
        for concrete in (str(h.repo), str(h.target), str(h.log_dir)):
            self.assertNotIn(concrete, public)
        # Other local toolchain/temp roots must not be published either.
        for local_path in (
            "/opt/homebrew/Cellar/rust",
            "/Library/Developer/CommandLineTools",
            "/private/tmp/yone-evidence-4a2f",
        ):
            with self.subTest(local_path=local_path):
                self.assertNotIn(local_path, public)
        self.assertIn("<local-path>", public)
        self.assertIn("[REDACTED-SYNTHETIC-CREDENTIAL]", public)
        self.assertIn("password: [REDACTED]", public)
        self.assertNotIn("disposable-hobbit-9", public)
        self.assertNotIn("s5-u-http-SENTINEL-deadbeef", public)
        self.assertNotIn("s5-p-socks-DO-NOT-LEAK-1234", public)
        self.assertNotIn("fixture progress \x1b", public)
        self.assertNotIn("\r", public)
        self.assertIn("fixture benign: all endpoints stayed on loopback", public)
        self.assertIn("test result: ok. 3 passed; 0 failed", public)
        self.assertIn("s5_named_contract: 202 checks, 0 failures", public)

        events = h.event_lines()
        self.assertEqual(
            [line for line in events if line.startswith("cargo args=")],
            [
                "cargo args=build --locked --offline -p yone-ffi --lib",
                "cargo args=test --locked --offline -p yone-ffi --test s5_named_ffi -- --nocapture",
            ],
        )
        target_flags = [line for line in events if line.startswith("cargo target=")]
        self.assertEqual(
            target_flags,
            [f"cargo target={h.target} offline=true net_offline=true"] * 2,
        )
        self.assertEqual(
            [line for line in events if line.startswith("sh args=")],
            [f"sh args={h.repo / RUNNER_REL} {h.target} target={h.target} keep_build={h.log_dir}/c-host-build"],
        )

    def test_build_failure_is_not_published_and_preserves_exit_status(self) -> None:
        self._assert_demo_failure("MOCK_BUILD_EXIT", "7", expected_stages=["cargo"])

    def test_rust_failure_is_not_published_and_preserves_exit_status(self) -> None:
        self._assert_demo_failure(
            "MOCK_TEST_EXIT", "13", expected_stages=["cargo", "cargo"],
            extra={"MOCK_RUST_MARKER": "absent"},
        )

    def test_c_host_failure_is_not_published_and_preserves_exit_status(self) -> None:
        self._assert_demo_failure("MOCK_STAGE3_EXIT", "19", expected_stages=["cargo", "cargo", "sh"])

    def _assert_demo_failure(self, exit_name: str, exit_value: str, expected_stages: list[str], extra: dict[str, str] | None = None) -> None:
        h = DemoHarness()
        # Deliberately include credential/path material in the failing output.
        unsafe_lines = [
            f"fixture failure diagnostic at {h.repo}/src/lib.rs and {h.target}/debug/fixture",
            f"fixture failure headers {' '.join(USERS + PASSWORDS)} {b64(USERS[0] + ':' + PASSWORDS[0])}",
            "fixture failure local home /Users/demo-account-zw9/private.log",
        ]
        env = {
            "MOCK_BUILD_OUTPUT_FILE": h.fixture("build.log", ["fixture build ok"]),
            "MOCK_TEST_OUTPUT_FILE": h.fixture("test.log", ["fixture test output"]),
            "MOCK_STAGE3_OUTPUT_FILE": h.fixture("stage3.log", ["fixture C host output"]),
            exit_name: exit_value,
            **(extra or {}),
        }
        # Populate the selected failing stage with unsafe material so no
        # redaction path can hide a publication regression.
        if exit_name == "MOCK_BUILD_EXIT":
            env["MOCK_BUILD_OUTPUT_FILE"] = h.fixture("build.log", unsafe_lines)
        elif exit_name == "MOCK_TEST_EXIT":
            env["MOCK_TEST_OUTPUT_FILE"] = h.fixture("test.log", unsafe_lines)
        else:
            env["MOCK_STAGE3_OUTPUT_FILE"] = h.fixture("stage3.log", unsafe_lines)
        result = h.run(**env)
        self.assertEqual(result.returncode, int(exit_value), result.stderr)
        self.assertFalse(h.public_log.exists(), "a failed demonstration must not publish a transcript")
        self.assertEqual(h.log_names(), ["c-host-build"])
        h.assert_no_temporary_logs(self)
        self.assertIn("no transcript was published", result.stderr)
        self.assertNotIn("public transcript saved", result.stdout)
        for token in secret_tokens():
            with self.subTest(leaked_token=token):
                self.assertNotIn(token, result.stdout + result.stderr)
        self.assertNotIn("demo-account-zw9", result.stdout + result.stderr)
        events = h.event_lines()
        stages = [line.split(" ", 1)[0] for line in events if line.startswith(("cargo args=", "sh args="))]
        self.assertEqual(stages, expected_stages)

    def test_sanitizer_process_failure_fails_closed(self) -> None:
        h = DemoHarness()
        broken = h.mock_bin / "python3"
        write_exact(broken, MOCK_BROKEN_PYTHON)
        broken.chmod(0o755)
        env = {
            "MOCK_BUILD_OUTPUT_FILE": h.fixture("build.log", success_lines(h, "build")),
            "MOCK_TEST_OUTPUT_FILE": h.fixture("test.log", success_lines(h, "test")),
            "MOCK_STAGE3_OUTPUT_FILE": h.fixture("stage3.log", success_lines(h, "stage3")),
        }
        result = h.run(**env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("broken sanitizer invoked", h.event_lines())
        self.assertFalse(h.public_log.exists())
        self.assertEqual(h.log_names(), ["c-host-build"])
        h.assert_no_temporary_logs(self)
        self.assertIn("public transcript audit failed; no transcript was published", result.stderr)
        self.assertNotIn("public transcript saved", result.stdout)
        for token in secret_tokens():
            self.assertNotIn(token, result.stdout + result.stderr)

    def test_audit_mismatch_fails_closed_without_publishing(self) -> None:
        joined = USERS[0] + ":" + PASSWORDS[0]
        obfuscate_join = "\x01".join(joined[i : i + 3] for i in range(0, len(joined), 3))
        cases = {
            "synthetic_username_split_by_control": "s5-u-http-\x01SENTINEL-7a91",
            # Split inside the family prefix: the defensive s5-* regex must
            # not partially match before the control byte joins the exact token.
            "synthetic_password_split_by_control": "s5-p-ht\x01tp-SECRET-4d2c8e",
            "encoded_basic_split_into_short_runs": obfuscate_join,
            "home_path_split_by_control": "/Us\x01ers/demo-account-zw9/private.log",
            "local_prefix_path_split_by_control": "/o\x01pt/homebrew/bin/fixture",
        }
        for name, material in cases.items():
            with self.subTest(case=name):
                h = DemoHarness()
                env = {
                    # Before publication the control byte is stripped. The token
                    # only becomes visible to the final auditor, which must stop.
                    "MOCK_BUILD_OUTPUT_FILE": h.fixture("build.log", ["fixture benign build"]),
                    "MOCK_TEST_OUTPUT_FILE": h.fixture("test.log", [f"fixture diagnostic: {material}"]),
                    "MOCK_STAGE3_OUTPUT_FILE": h.fixture("stage3.log", ["fixture benign host"]),
                }
                result = h.run(**env)
                self.assertEqual(result.returncode, 2, (name, result.stdout, result.stderr))
                self.assertFalse(h.public_log.exists(), name)
                self.assertEqual(h.log_names(), ["c-host-build"], name)
                h.assert_no_temporary_logs(self)
                self.assertIn("public transcript audit failed; no transcript was published", result.stderr)
                self.assertIn("public transcript audit failed:", result.stderr)
                self.assertNotIn("public transcript saved", result.stdout)

    def test_missing_pass_markers_do_not_publish_and_return_one(self) -> None:
        for marker_env in ("MOCK_RUST_MARKER", "MOCK_C_MARKER"):
            with self.subTest(missing=marker_env):
                h = DemoHarness()
                env = {
                    "MOCK_BUILD_OUTPUT_FILE": h.fixture("build.log", success_lines(h, "build")),
                    "MOCK_TEST_OUTPUT_FILE": h.fixture("test.log", ["fixture test text without the pass marker"]),
                    "MOCK_STAGE3_OUTPUT_FILE": h.fixture("stage3.log", ["fixture C text without the pass marker"]),
                    marker_env: "absent",
                }
                result = h.run(**env)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(h.public_log.exists(), "unverified demo output must not be published")
                self.assertEqual(h.log_names(), ["c-host-build"])
                h.assert_no_temporary_logs(self)
                self.assertIn("pass markers missing", result.stderr)
                self.assertNotIn("public transcript saved", result.stdout)

    def test_relative_paths_are_rejected_before_tools_or_logs(self) -> None:
        for variable, value in (("YONE_S5_CARGO_TARGET_DIR", "relative-target"), ("YONE_S5_DEMO_LOG_DIR", "relative-log")):
            with self.subTest(variable=variable):
                h = DemoHarness()
                result = h.run(**{variable: value})
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be absolute", result.stderr)
                self.assertFalse(h.log_dir.exists())
                self.assertEqual(h.event_lines(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
