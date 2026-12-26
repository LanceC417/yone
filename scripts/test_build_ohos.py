#!/usr/bin/env python3
"""Contract tests for scripts/build-ohos.sh.

These never cross-compile. A stub SDK, a stub cargo and stub LLVM tools make
the script's own contract observable: caller overrides are preserved, target
compilers and sysroot flags reach cargo, --locked/--offline are passed through,
paths with spaces work, and every missing-tool and probe failure exits with a
clear diagnostic instead of a silent success.

The flag contract is checked at the argument level instead of by echoing
variables. The stub cargo replays the target flags to a stub compiler the way
cc-rs does (whitespace splitting, or shell rules when CC_SHELL_ESCAPED_FLAGS
is set) and the stub compiler records the argument vector it was called with,
so the tests assert that --sysroot reaches the compiler as one argument with
its spaces intact. One test drives the real cc-rs from the offline cargo cache
against the same stub compiler, so the parsing rule is checked against cc-rs
itself and not only against this stub.
"""

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build-ohos.sh"
TRIPLE = "aarch64-unknown-linux-ohos"
TRIPLE_ENV = TRIPLE.replace("-", "_")
SYMBOLS = ("yone_invoke_json", "yone_string_free", "yone_abi_version")

STUB_CARGO = '''#!/usr/bin/env python3
"""Stub cargo.

Records the invocation and the target toolchain environment, then replays the
target C and C++ flags to the stub compilers the way cc-rs does: whitespace
splitting by default, shell rules when CC_SHELL_ESCAPED_FLAGS is set. The stub
compiler records the argument vector it actually receives.
"""
import os
import shlex
import subprocess
import sys

TARGET = "aarch64-unknown-linux-ohos"
NAMES = (
    "CC_" + TARGET.replace("-", "_"),
    "CXX_" + TARGET.replace("-", "_"),
    "AR_" + TARGET.replace("-", "_"),
    "CFLAGS_" + TARGET.replace("-", "_"),
    "CXXFLAGS_" + TARGET.replace("-", "_"),
    "CARGO_TARGET_" + TARGET.replace("-", "_").upper() + "_LINKER",
    "CC_SHELL_ESCAPED_FLAGS",
    "CARGO_TARGET_DIR",
)

with open(os.environ["STUB_RECORD"], "w", encoding="utf-8") as handle:
    handle.write("ARGV: " + " ".join(sys.argv[1:]) + "\\n")
    for name in NAMES:
        handle.write(name + "=" + os.environ.get(name, "") + "\\n")


def shell_escaped() -> bool:
    # cc-rs env_value_is_true: false only for "", "0", "false" and "no".
    return os.environ.get("CC_SHELL_ESCAPED_FLAGS", "") not in ("", "0", "false", "no")


def split(value: str) -> list:
    return shlex.split(value) if shell_escaped() else value.split()


for compiler_name, flags_name in (
    ("CC_" + TARGET.replace("-", "_"), "CFLAGS_" + TARGET.replace("-", "_")),
    ("CXX_" + TARGET.replace("-", "_"), "CXXFLAGS_" + TARGET.replace("-", "_")),
):
    compiler = os.environ.get(compiler_name, "")
    if not compiler:
        continue
    flags = split(os.environ.get(flags_name, ""))
    subprocess.run([compiler] + flags + ["-c", "probe.c", "-o", "probe.o"], check=False)

archive = os.path.join(
    os.environ.get("CARGO_TARGET_DIR", ""), TARGET, "release", "libyone_ffi.a"
)
os.makedirs(os.path.dirname(archive), exist_ok=True)
with open(archive, "wb") as handle:
    handle.write(b"")
'''

STUB_COMPILER = '''#!/usr/bin/env python3
"""Stub compiler: records the argument vector and the flag environment."""
import json
import os
import sys

argv = sys.argv[1:]
record = {
    "program": sys.argv[0],
    "argv": argv,
    "CC_SHELL_ESCAPED_FLAGS": os.environ.get("CC_SHELL_ESCAPED_FLAGS", ""),
    "CFLAGS_aarch64_unknown_linux_ohos": os.environ.get(
        "CFLAGS_aarch64_unknown_linux_ohos", ""
    ),
    "CXXFLAGS_aarch64_unknown_linux_ohos": os.environ.get(
        "CXXFLAGS_aarch64_unknown_linux_ohos", ""
    ),
}
with open(os.environ["STUB_CLANG_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(record) + "\\n")

out = None
for index, item in enumerate(argv):
    if item == "-o" and index + 1 < len(argv):
        out = argv[index + 1]
if out:
    with open(out, "wb") as handle:
        handle.write(b"")
sys.exit(0)
'''

STUB_READELF = '''#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    -h) echo 'Class: ELF64'; echo 'Machine: AArch64'; exit 0 ;;
    -d) for lib in $STUB_NEEDED; do
          echo " 0x1 (NEEDED) Shared library: [$lib]"
        done; exit 0 ;;
    --dyn-syms) for sym in $STUB_SYMBOLS; do
          echo " 1: 0000 8 FUNC GLOBAL DEFAULT 1 $sym"
        done; exit 0 ;;
  esac
done
exit 0
'''


def write_executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def workspace_cc_version() -> str:
    """The cc version the workspace locks, so the real cc-rs probe matches."""
    try:
        text = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    except OSError:
        return ""
    for block in text.split("[[package]]"):
        if 'name = "cc"' not in block:
            continue
        for line in block.splitlines():
            if line.strip().startswith("version = "):
                return line.split("=", 1)[1].strip().strip('"')
    return ""


def host_triple() -> str:
    try:
        result = subprocess.run(
            ["rustc", "-vV"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    for line in result.stdout.splitlines():
        if line.startswith("host: "):
            return line.split(":", 1)[1].strip()
    return ""


class BuildOhosContractTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.temporary = Path(temporary.name)
        # A space in every path proves quoting end to end.
        self.root = self.temporary / "ohos sdk with space"
        self.sdk = self.root / "native sdk"
        self.bin = self.sdk / "llvm" / "bin"
        self.sysroot = self.sdk / "sysroot"
        self.target_dir = self.root / "target dir"
        self.stubs = self.root / "stubs"
        self.record = self.root / "cargo-record.txt"
        self.clang_log = self.root / "clang-argv.jsonl"
        self.make_sdk(self.sdk)
        self.stub_tools()

    def make_sdk(self, sdk: Path) -> None:
        bin_dir = sdk / "llvm" / "bin"
        (sdk / "sysroot" / "usr" / "lib" / "aarch64-linux-ohos").mkdir(parents=True)
        (sdk / "sysroot" / "usr" / "lib" / "aarch64-linux-ohos" / "libace_napi.z.so").write_bytes(b"")
        bin_dir.mkdir(parents=True, exist_ok=True)
        for tool in (f"{TRIPLE}-clang", f"{TRIPLE}-clang++"):
            write_executable(bin_dir / tool, STUB_COMPILER)
        write_executable(bin_dir / "llvm-ar", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "llvm-readelf", STUB_READELF)

    def stub_tools(self) -> None:
        write_executable(self.stubs / "cargo", STUB_CARGO)

    def environment(self, **extra: str) -> dict:
        env = dict(os.environ)
        env["PATH"] = f"{self.stubs}{os.pathsep}{env.get('PATH', '')}"
        env["OHOS_SDK_NATIVE_ROOT"] = str(self.sdk)
        env["CARGO_TARGET_DIR"] = str(self.target_dir)
        env["STUB_RECORD"] = str(self.record)
        env["STUB_CLANG_LOG"] = str(self.clang_log)
        env["STUB_NEEDED"] = "libace_napi.z.so libc.so"
        env["STUB_SYMBOLS"] = " ".join(SYMBOLS)
        for name in (
            f"CC_{TRIPLE_ENV}",
            f"CXX_{TRIPLE_ENV}",
            f"AR_{TRIPLE_ENV}",
            f"CFLAGS_{TRIPLE_ENV}",
            f"CXXFLAGS_{TRIPLE_ENV}",
            f"CARGO_TARGET_{TRIPLE_ENV.upper()}_LINKER",
            "CC_SHELL_ESCAPED_FLAGS",
        ):
            env.pop(name, None)
        env.update(extra)
        return env

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sh", str(SCRIPT), *args],
            cwd=str(ROOT),
            env=self.environment(**extra),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def compiler_calls(self) -> list:
        """Every stub compiler invocation, in order."""
        if not self.clang_log.exists():
            return []
        lines = self.clang_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def compile_calls(self) -> list:
        """The invocations that mirror a cc-rs compile (not the link probe)."""
        return [
            call
            for call in self.compiler_calls()
            if "-c" in call["argv"] and "-shared" not in call["argv"]
        ]

    def c_calls(self) -> list:
        return [call for call in self.compile_calls() if call["program"].endswith(f"{TRIPLE}-clang")]

    def cxx_calls(self) -> list:
        return [call for call in self.compile_calls() if call["program"].endswith(f"{TRIPLE}-clang++")]

    def sysroot_arguments(self, call: dict) -> list:
        return [item for item in call["argv"] if item.startswith("--sysroot=")]

    def test_default_run_passes_target_toolchain_and_locked_flags(self) -> None:
        result = self.run_script("--offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.record.read_text(encoding="utf-8")
        self.assertIn("--locked", record)
        self.assertIn("--offline", record)
        self.assertIn("--release", record)
        self.assertIn(f"--target {TRIPLE}", record)
        self.assertIn("-p yone-ffi", record)
        self.assertIn(f"CC_{TRIPLE_ENV}={self.bin}/{TRIPLE}-clang", record)
        self.assertIn(f"CXX_{TRIPLE_ENV}={self.bin}/{TRIPLE}-clang++", record)
        self.assertIn(f"AR_{TRIPLE_ENV}={self.bin}/llvm-ar", record)
        self.assertIn(f"CFLAGS_{TRIPLE_ENV}=--sysroot='{self.sysroot}'", record)
        self.assertIn(f"CXXFLAGS_{TRIPLE_ENV}=--sysroot='{self.sysroot}'", record)
        self.assertIn(
            f"CARGO_TARGET_{TRIPLE_ENV.upper()}_LINKER={self.bin}/{TRIPLE}-clang", record
        )
        self.assertIn("link probe ok", result.stdout)

    def test_sysroot_reaches_the_compiler_as_one_argument(self) -> None:
        """The sysroot path with spaces must not be split into several words."""
        result = self.run_script("--offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.compile_calls()
        self.assertEqual(len(calls), 2, "the C and the C++ compiler must both run")
        expected = f"--sysroot={self.sysroot}"
        for call in calls:
            self.assertEqual(
                self.sysroot_arguments(call),
                [expected],
                "the sysroot must reach the compiler as a single argument",
            )
            self.assertNotIn("with", call["argv"])
            self.assertNotIn("space", call["argv"])
            self.assertEqual(
                call["CC_SHELL_ESCAPED_FLAGS"],
                "1",
                "cc-rs must parse the flags with shell rules",
            )

    def test_caller_flags_override_reach_the_compiler_unchanged(self) -> None:
        result = self.run_script(
            "--no-probe",
            CFLAGS_aarch64_unknown_linux_ohos="-O2 -DFOO=1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.record.read_text(encoding="utf-8")
        self.assertIn(f"CFLAGS_{TRIPLE_ENV}=-O2 -DFOO=1", record)
        c_call = self.c_calls()
        self.assertEqual(len(c_call), 1)
        self.assertEqual(c_call[0]["argv"][:2], ["-O2", "-DFOO=1"])
        self.assertEqual(self.sysroot_arguments(c_call[0]), [], "the caller wins")
        # The untouched C++ variable keeps the SDK sysroot.
        cxx_call = self.cxx_calls()
        self.assertEqual(len(cxx_call), 1)
        self.assertEqual(
            self.sysroot_arguments(cxx_call[0]), [f"--sysroot={self.sysroot}"]
        )

    def test_sysroot_without_spaces_stays_unquoted(self) -> None:
        plain_sdk = self.temporary / "plainsdk"
        self.assertNotIn(" ", str(plain_sdk))
        self.make_sdk(plain_sdk)
        result = self.run_script("--no-probe", OHOS_SDK_NATIVE_ROOT=str(plain_sdk))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.compile_calls()
        self.assertEqual(len(calls), 2)
        expected = f"--sysroot={plain_sdk / 'sysroot'}"
        for call in calls:
            self.assertEqual(self.sysroot_arguments(call), [expected])
            self.assertEqual(
                call["CC_SHELL_ESCAPED_FLAGS"],
                "",
                "a sysroot without spaces needs no shell escaping",
            )

    def test_disabled_shell_escaped_flags_with_a_spaced_sysroot_is_rejected(self) -> None:
        result = self.run_script(CC_SHELL_ESCAPED_FLAGS="0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("CC_SHELL_ESCAPED_FLAGS", result.stderr)
        self.assertEqual(self.compiler_calls(), [], "the compiler must not be reached")

    def test_missing_sdk_reports_a_clear_error(self) -> None:
        result = self.run_script(OHOS_SDK_NATIVE_ROOT=str(self.root / "absent"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("OHOS_SDK_NATIVE_ROOT", result.stderr)

    def test_missing_sdk_tool_reports_the_tool(self) -> None:
        (self.bin / "llvm-ar").unlink()
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("llvm-ar", result.stderr)

    def test_unknown_argument_is_rejected(self) -> None:
        result = self.run_script("--nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown argument", result.stderr)

    def test_probe_requires_the_napi_dependency(self) -> None:
        result = self.run_script(STUB_NEEDED="libc.so")
        self.assertEqual(result.returncode, 1)
        self.assertIn("libace_napi.z.so", result.stderr)

    def test_probe_rejects_a_host_path_dependency(self) -> None:
        result = self.run_script(STUB_NEEDED="libace_napi.z.so /usr/lib/libhost.dylib")
        self.assertEqual(result.returncode, 1)
        self.assertIn("host path", result.stderr)

    def test_probe_requires_all_three_exported_symbols(self) -> None:
        result = self.run_script(STUB_SYMBOLS="yone_invoke_json yone_string_free")
        self.assertEqual(result.returncode, 1)
        self.assertIn("yone_abi_version", result.stderr)

    def test_probe_rejects_a_non_aarch64_object(self) -> None:
        write_executable(
            self.bin / "llvm-readelf",
            "#!/bin/sh\n"
            'for arg in "$@"; do\n'
            '  case "$arg" in\n'
            "    -h) echo 'Class: ELF64'; echo 'Machine: x86-64'; exit 0 ;;\n"
            "    -d) echo ' 0x1 (NEEDED) Shared library: [libace_napi.z.so]'; exit 0 ;;\n"
            "    --dyn-syms) for sym in $STUB_SYMBOLS; do\n"
            "          echo \" 1: 0000 8 FUNC GLOBAL DEFAULT 1 $sym\"\n"
            "        done; exit 0 ;;\n"
            "  esac\n"
            "done\n"
            "exit 0\n",
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("AArch64", result.stderr)

    def test_real_cc_rs_keeps_the_quoted_sysroot_in_one_argument(self) -> None:
        """The same rule, checked against cc-rs itself and not only the stub."""
        version = workspace_cc_version()
        host = host_triple()
        if not version or not host:
            self.skipTest("no rustc host triple or no locked cc version")
        crate = self.temporary / "cc probe crate"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            "[package]\n"
            'name = "cc-argv-probe"\n'
            'version = "0.0.0"\n'
            'edition = "2021"\n'
            'build = "build.rs"\n'
            "\n"
            "[build-dependencies]\n"
            f'cc = "={version}"\n',
            encoding="utf-8",
        )
        (crate / "build.rs").write_text(
            "fn main() {\n"
            '    cc::Build::new().file("probe.c").compile_intermediates();\n'
            "}\n",
            encoding="utf-8",
        )
        (crate / "probe.c").write_text(
            "int probe_value(void) { return 1; }\n", encoding="utf-8"
        )
        (crate / "src" / "lib.rs").write_text("pub fn probe() {}\n", encoding="utf-8")

        log = self.temporary / "real-cc-argv.jsonl"
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(crate / "target")
        env["STUB_CLANG_LOG"] = str(log)
        env[f"CC_{host.replace('-', '_')}"] = str(self.bin / f"{TRIPLE}-clang")
        env[f"CFLAGS_{host.replace('-', '_')}"] = f"--sysroot='{self.sysroot}'"
        env["CC_SHELL_ESCAPED_FLAGS"] = "1"
        cargo_home = ROOT.parent / ".cargo-home"
        if cargo_home.is_dir():
            env["CARGO_HOME"] = str(cargo_home)
        result = subprocess.run(
            ["cargo", "build", "--offline"],
            cwd=str(crate),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if result.returncode != 0 and "no matching package" in result.stdout:
            self.skipTest("the cc crate is not in the offline cargo cache")
        self.assertEqual(result.returncode, 0, result.stdout)
        lines = log.read_text(encoding="utf-8").splitlines()
        calls = [json.loads(line) for line in lines if line.strip()]
        compiles = [call for call in calls if "-c" in call["argv"]]
        self.assertTrue(compiles, "cc-rs must have invoked the compiler")
        expected = f"--sysroot={self.sysroot}"
        for call in compiles:
            self.assertEqual(
                [item for item in call["argv"] if item.startswith("--sysroot=")],
                [expected],
                "real cc-rs must hand the sysroot over as one argument",
            )


if __name__ == "__main__":
    unittest.main()
