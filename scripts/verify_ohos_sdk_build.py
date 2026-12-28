#!/usr/bin/env python3
"""Verify the real OpenHarmony native SDK build on two paths.

The contract of scripts/build-ohos.sh is checked with stubs by
scripts/test_build_ohos.py. This entry checks the same contract against the
real SDK that is installed on this machine, on two paths that each start from
an empty target directory:

  default  the SDK in its default location, a target directory without spaces
  spaced   the same SDK reached through a path that contains spaces, together
           with a target directory that contains spaces

For both paths the entry cross compiles the AArch64 static archive, compiles a
minimal C module and a N-API module with the SDK compiler, links both with
-Wl,--no-undefined and then checks the products: the architecture is AArch64,
no product depends on a host path, the N-API module depends on
libace_napi.z.so and the three exported symbols yone_invoke_json,
yone_string_free and yone_abi_version are present.

The toolchain is chosen by a read-only probe. The build only works with an
installed toolchain that provides the aarch64-unknown-linux-ohos target, so
the probe asks rustup which installed toolchains have that target and uses
the first one that does, preferring the default toolchain. Nothing is
installed, no toolchain is switched globally and the SDK is never modified.
When no installed toolchain provides the target, the entry reports the layer
as unverified and exits non-zero instead of pretending it passed.

Exit codes: 0 every requested path was built and verified, 1 a requested path
failed, 2 usage error, 3 the layer is unverified (no SDK, no toolchain with
the target, no rustup).
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "scripts" / "build-ohos.sh"
TRIPLE = "aarch64-unknown-linux-ohos"
SYMBOLS = ("yone_invoke_json", "yone_string_free", "yone_abi_version")
DEFAULT_SDK = "/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native"
NAPI_LIBRARY = "libace_napi.z.so"
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_UNVERIFIED = 3

MINIMAL_C = """#include <stddef.h>
#include <stdint.h>
#include "yone.h"

uint32_t yone_probe_abi(void) {
  return yone_abi_version();
}

int yone_probe_invoke(void) {
  char *reply = yone_invoke_json("{\\"method\\":\\"core.info\\"}");
  if (reply != NULL) {
    yone_string_free(reply);
  }
  return 0;
}
"""

NAPI_MODULE = """#include <stddef.h>
#include <stdint.h>
#include "napi/native_api.h"
#include "yone.h"

static napi_value abi(napi_env env, napi_callback_info info) {
  (void)info;
  napi_value result = NULL;
  napi_create_uint32(env, yone_abi_version(), &result);
  return result;
}

static napi_value invoke(napi_env env, napi_callback_info info) {
  (void)info;
  char *reply = yone_invoke_json("{\\"method\\":\\"core.info\\"}");
  if (reply != NULL) {
    yone_string_free(reply);
  }
  napi_value result = NULL;
  napi_get_undefined(env, &result);
  return result;
}

static napi_value register_exports(napi_env env, napi_value exports) {
  napi_property_descriptor descriptors[] = {
    { "abi", NULL, abi, NULL, NULL, NULL, napi_default, NULL },
    { "invoke", NULL, invoke, NULL, NULL, NULL, napi_default, NULL },
  };
  napi_define_properties(env, exports,
                         sizeof(descriptors) / sizeof(descriptors[0]),
                         descriptors);
  return exports;
}

static napi_module probe_module = {
  .nm_version = 1,
  .nm_flags = 0,
  .nm_filename = NULL,
  .nm_register_func = register_exports,
  .nm_modname = "yoneprobe",
  .nm_priv = NULL,
  .reserved = { 0 },
};

__attribute__((constructor)) void register_yone_probe_module(void) {
  napi_module_register(&probe_module);
}
"""


def run(command: list, cwd: Path, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        check=False,
    )


def probe_toolchains() -> dict:
    """Read-only probe of the installed toolchains and their targets."""
    report = {"toolchains": [], "selected": "", "reason": ""}
    try:
        listing = run(["rustup", "toolchain", "list"], ROOT, dict(os.environ))
    except OSError as error:
        report["reason"] = f"rustup is not available: {error}"
        return report
    if listing.returncode != 0:
        report["reason"] = f"rustup toolchain list failed: {listing.stdout.strip()}"
        return report
    default_name = ""
    names = []
    for line in listing.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        name = line.split(" ")[0]
        names.append(name)
        if "(default)" in line:
            default_name = name
    for name in names:
        targets = run(
            ["rustup", "target", "list", "--installed", "--toolchain", name],
            ROOT,
            dict(os.environ),
        )
        installed = targets.stdout.split()
        report["toolchains"].append(
            {
                "toolchain": name,
                "targets": installed,
                "has_target": TRIPLE in installed,
                "is_default": name == default_name,
            }
        )
    usable = [item for item in report["toolchains"] if item["has_target"]]
    if not usable:
        report["reason"] = (
            "no installed toolchain provides the "
            f"{TRIPLE} target; install one or stop here, this layer stays unverified"
        )
        return report
    usable.sort(key=lambda item: not item["is_default"])
    report["selected"] = usable[0]["toolchain"]
    return report


def prepare_path(name: str, sdk_source: Path, work_dir: Path) -> dict:
    """One path configuration: the SDK root, the target directory and a work
    directory. The target directory starts empty."""
    if name == "spaced":
        sdk_root = work_dir / "SDK with spaces" / "native"
        sdk_root.parent.mkdir(parents=True, exist_ok=True)
        if not sdk_root.exists():
            os.symlink(sdk_source, sdk_root)
        target_dir = work_dir / "target with spaces"
        label = "SDK with spaces + target with spaces"
    else:
        sdk_root = sdk_source
        target_dir = work_dir / "target default"
        label = "default SDK path + default target"
    target_dir.mkdir(parents=True, exist_ok=True)
    module_dir = work_dir / f"modules {name}"
    module_dir.mkdir(parents=True, exist_ok=True)
    return {
        "name": name,
        "label": label,
        "sdk": sdk_root,
        "target_dir": target_dir,
        "module_dir": module_dir,
        "work_dir": work_dir / f"work {name}",
    }


def sdk_tools(sdk: Path) -> dict:
    return {
        "clang": sdk / "llvm" / "bin" / f"{TRIPLE}-clang",
        "readelf": sdk / "llvm" / "bin" / "llvm-readelf",
        "sysroot": sdk / "sysroot",
        "lib_dir": sdk / "sysroot" / "usr" / "lib" / "aarch64-linux-ohos",
        "napi": sdk / "sysroot" / "usr" / "lib" / "aarch64-linux-ohos" / NAPI_LIBRARY,
    }


def cross_compile(config: dict, toolchain: str, evidence: Path) -> dict:
    """Cross compile the AArch64 static archive with the SDK toolchain."""
    target_dir = config["target_dir"]
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["OHOS_SDK_NATIVE_ROOT"] = str(config["sdk"])
    work = config["work_dir"]
    work.mkdir(parents=True, exist_ok=True)
    command = ["rustup", "run", toolchain, "sh", str(BUILD_SCRIPT), "--offline"]
    log = evidence / "build.log"
    with log.open("w", encoding="utf-8") as handle:
        result = subprocess.run(
            command,
            cwd=str(work),
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            check=False,
        )
    archive = target_dir / TRIPLE / "release" / "libyone_ffi.a"
    return {
        "returncode": result.returncode,
        "log": str(log),
        "archive": archive,
        "archive_exists": archive.exists(),
        "archive_size": archive.stat().st_size if archive.exists() else 0,
        "command": " ".join(command),
    }


def compile_module(config: dict, source_name: str, source_text: str, output: Path,
                    link_napi: bool) -> dict:
    """Compile and link one module with the SDK compiler."""
    tools = sdk_tools(config["sdk"])
    source = config["module_dir"] / source_name
    source.write_text(source_text, encoding="utf-8")
    command = [
        str(tools["clang"]),
        f"--sysroot={tools['sysroot']}",
        f"-I{ROOT / 'crates' / 'yone-ffi' / 'include'}",
        f"-L{tools['lib_dir']}",
        "-fPIC",
        "-shared",
        "-Wl,--no-undefined",
        "-o",
        str(output),
        str(source),
        str(config["archive"]),
    ]
    if link_napi:
        command.append(str(tools["napi"]))
    result = run(command, config["work_dir"], dict(os.environ))
    return {
        "command": " ".join(command),
        "argv": command,
        "returncode": result.returncode,
        "output": result.stdout,
        "path": output,
        "exists": output.exists(),
    }


def readelf(config: dict, *arguments: str) -> subprocess.CompletedProcess:
    return run(
        [str(sdk_tools(config["sdk"])["readelf"]), *arguments],
        config["work_dir"],
        dict(os.environ),
    )


def verify_module(config: dict, module: dict, evidence: Path, label: str,
                  needs_napi: bool) -> dict:
    """Check architecture, dynamic dependencies and the exported symbols."""
    result = {"label": label, "path": str(module["path"]), "ok": False, "problems": []}
    sysroot_arguments = [
        item for item in module.get("argv", []) if item.startswith("--sysroot=")
    ]
    result["sysroot_arguments"] = sysroot_arguments
    if len(sysroot_arguments) != 1:
        result["problems"].append(
            f"the sysroot must be one argument, got {len(sysroot_arguments)}"
        )
    if not module["exists"]:
        result["problems"].append("the module was not produced")
        return result
    header = readelf(config, "-h", str(module["path"]))
    (evidence / f"{label}.header.txt").write_text(header.stdout, encoding="utf-8")
    machine = ""
    for line in header.stdout.splitlines():
        if "Machine:" in line:
            machine = line.split(":", 1)[1].strip()
    result["machine"] = machine
    if "AArch64" not in machine:
        result["problems"].append(f"the architecture is {machine or 'unknown'}")

    dynamic = readelf(config, "-d", str(module["path"]))
    (evidence / f"{label}.dynamic.txt").write_text(dynamic.stdout, encoding="utf-8")
    needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic.stdout)
    result["needed"] = needed
    (evidence / f"{label}.needed.txt").write_text(
        "\n".join(needed) + ("\n" if needed else ""), encoding="utf-8"
    )
    host_paths = [item for item in needed if "/" in item]
    result["host_paths"] = host_paths
    if host_paths:
        result["problems"].append(f"it depends on a host path: {host_paths}")
    runpaths = [
        line.strip()
        for line in dynamic.stdout.splitlines()
        if "RPATH" in line or "RUNPATH" in line
    ]
    result["runpath"] = runpaths
    for line in runpaths:
        for item in re.findall(r"\[(.*?)\]", line):
            if item.startswith("/"):
                result["problems"].append(f"it carries a host path in {line}")
    if needs_napi and NAPI_LIBRARY not in needed:
        result["problems"].append(f"it does not depend on {NAPI_LIBRARY}")

    symbols = readelf(config, "--dyn-syms", "-W", str(module["path"]))
    (evidence / f"{label}.dynsyms.txt").write_text(symbols.stdout, encoding="utf-8")
    found = {}
    for symbol in SYMBOLS:
        found[symbol] = bool(re.search(rf"\b{re.escape(symbol)}\b", symbols.stdout))
    result["symbols"] = found
    missing = [name for name, present in found.items() if not present]
    if missing:
        result["problems"].append(f"it does not export {missing}")
    result["ok"] = not result["problems"]
    return result


def verify_path(config: dict, toolchain: str, evidence: Path) -> dict:
    """Build and verify one path."""
    evidence.mkdir(parents=True, exist_ok=True)
    summary = {
        "name": config["name"],
        "label": config["label"],
        "sdk": str(config["sdk"]),
        "target_dir": str(config["target_dir"]),
        "target_dir_started_empty": not any(config["target_dir"].iterdir()),
        "toolchain": toolchain,
        "problems": [],
    }
    build = cross_compile(config, toolchain, evidence)
    summary["build"] = build
    if build["returncode"] != 0 or not build["archive_exists"]:
        summary["problems"].append(
            f"the cross compile failed (exit code {build['returncode']}, log {build['log']})"
        )
        summary["ok"] = False
        return summary
    config["archive"] = build["archive"]

    modules = []
    minimal = compile_module(
        config,
        "minimal_c.c",
        MINIMAL_C,
        config["module_dir"] / "libyone_minimal_c.so",
        link_napi=False,
    )
    (evidence / "minimal_c.c").write_text(MINIMAL_C, encoding="utf-8")
    minimal["log"] = evidence / "minimal_c.build.log"
    minimal["log"].write_text(minimal["output"], encoding="utf-8")
    (evidence / "libyone_minimal_c.command.json").write_text(
        json.dumps(minimal["argv"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if minimal["returncode"] != 0:
        summary["problems"].append("the minimal C module did not build")
    modules.append(
        verify_module(config, minimal, evidence, "libyone_minimal_c", needs_napi=False)
    )

    napi = compile_module(
        config,
        "napi_module.c",
        NAPI_MODULE,
        config["module_dir"] / "libyone_napi_module.so",
        link_napi=True,
    )
    (evidence / "napi_module.c").write_text(NAPI_MODULE, encoding="utf-8")
    napi["log"] = evidence / "napi_module.build.log"
    napi["log"].write_text(napi["output"], encoding="utf-8")
    (evidence / "libyone_napi_module.command.json").write_text(
        json.dumps(napi["argv"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if napi["returncode"] != 0:
        summary["problems"].append("the N-API module did not build")
    modules.append(
        verify_module(config, napi, evidence, "libyone_napi_module", needs_napi=True)
    )

    summary["modules"] = modules
    for module in modules:
        summary["problems"].extend(f"{module['label']}: {item}" for item in module["problems"])
    summary["ok"] = not summary["problems"]
    return summary


def write_summary(summary: dict, evidence: Path) -> None:
    lines = [
        f"# 路径 {summary['name']} — {summary['label']}",
        "",
        f"- SDK：{summary['sdk']}",
        f"- 目标目录：{summary['target_dir']}",
        f"- 目标目录初始为空：{summary['target_dir_started_empty']}",
        f"- 工具链：{summary['toolchain']}",
    ]
    build = summary.get("build")
    if build:
        lines.append(f"- 构建命令：{build['command']}")
        lines.append(f"- 构建退出码：{build['returncode']}")
        lines.append(f"- 构建日志：{build['log']}")
        lines.append(
            f"- 静态库：{build['archive']}（{build['archive_size']} 字节）"
        )
    for module in summary.get("modules", []):
        lines.append("")
        lines.append(f"## {module['label']}")
        lines.append(f"- 架构：{module.get('machine', '未知')}")
        sysroot_arguments = module.get("sysroot_arguments", [])
        lines.append(
            "- sysroot 参数个数："
            + str(len(sysroot_arguments))
            + (f"（{sysroot_arguments[0]}）" if sysroot_arguments else "（无）")
        )
        lines.append(f"- NEEDED：{' '.join(module.get('needed', [])) or '（无）'}")
        lines.append(f"- 宿主路径依赖：{'无' if not module.get('host_paths') else module['host_paths']}")
        for symbol in SYMBOLS:
            state = "存在" if module.get("symbols", {}).get(symbol) else "缺失"
            lines.append(f"- 符号 {symbol}：{state}")
    lines.append("")
    lines.append(f"结论：{'verified' if summary.get('ok') else 'failed'}")
    if summary["problems"]:
        lines.append("问题：")
        for problem in summary["problems"]:
            lines.append(f"- {problem}")
    (evidence / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(
        description="build and verify the real OHOS SDK archive on the default and the spaced path"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--default", action="store_true", help="verify the default SDK path")
    group.add_argument("--spaced", action="store_true", help="verify the spaced SDK path")
    group.add_argument("--all", action="store_true", help="verify both paths")
    parser.add_argument(
        "--sdk-root",
        default=os.environ.get("OHOS_SDK_NATIVE_ROOT", DEFAULT_SDK),
        help="the real native SDK used for the spaced path",
    )
    parser.add_argument(
        "--output-dir",
        default=str(ROOT / ".local" / "yone-cards" / "01" / "batch-ohos-isolation" / "sdk-build"),
        help="directory the evidence is written to",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary work directory")
    args = parser.parse_args(argv)

    requested = []
    if args.all or args.default:
        requested.append("default")
    if args.all or args.spaced:
        requested.append("spaced")
    if not requested:
        parser.error("choose --default, --spaced or --all")

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    print("=== OHOS 真实 SDK 构建验证 ===")
    probe = probe_toolchains()
    probe_lines = ["# 已安装工具链与目标探测（只读）", ""]
    for item in probe["toolchains"]:
        mark = "有" if item["has_target"] else "无"
        flag = "（默认）" if item["is_default"] else ""
        probe_lines.append(
            f"- {item['toolchain']}{flag}：{mark} {TRIPLE}；已安装目标 "
            + ", ".join(item["targets"])
        )
    probe_lines.append("")
    if not probe["selected"]:
        probe_lines.append(f"结论：unverified — {probe['reason']}")
        print(probe["reason"])
        (output_dir / "toolchain-probe.txt").write_text(
            "\n".join(probe_lines) + "\n", encoding="utf-8"
        )
        return EXIT_UNVERIFIED
    probe_lines.append(f"结论：使用 {probe['selected']}（已安装且带有 {TRIPLE} 目标）")
    for item in probe["toolchains"]:
        mark = "有" if item["has_target"] else "无"
        flag = "（默认）" if item["is_default"] else ""
        print(f"  {item['toolchain']}{flag}：{TRIPLE} {mark}；已安装 {', '.join(item['targets'])}")
    print(f"  选中工具链：{probe['selected']}")
    (output_dir / "toolchain-probe.txt").write_text(
        "\n".join(probe_lines) + "\n", encoding="utf-8"
    )

    sdk_source = Path(args.sdk_root).expanduser().resolve()
    if not (sdk_source / "llvm" / "bin").is_dir():
        print(f"unverified: no OHOS native SDK at {sdk_source}")
        return EXIT_UNVERIFIED

    work_root = Path(tempfile.mkdtemp(prefix="yone-ohos-sdk-build."))
    summaries = []
    try:
        for name in requested:
            print(f"\n--- 路径 {name} ---")
            config = prepare_path(name, sdk_source, work_root / name)
            print(f"SDK：{config['sdk']}")
            print(f"目标目录：{config['target_dir']}（初始为空：{not any(config['target_dir'].iterdir())}）")
            evidence = output_dir / name
            evidence.mkdir(parents=True, exist_ok=True)
            summary = verify_path(config, probe["selected"], evidence)
            summaries.append(summary)
            write_summary(summary, evidence)
            build = summary.get("build", {})
            print(f"构建退出码：{build.get('returncode')}，日志：{build.get('log')}")
            for module in summary.get("modules", []):
                print(
                    f"  {module['label']}：架构 {module.get('machine', '未知')}；"
                    f"NEEDED {' '.join(module.get('needed', [])) or '（无）'}；"
                    f"宿主路径依赖 {'无' if not module.get('host_paths') else module['host_paths']}"
                )
                for symbol in SYMBOLS:
                    state = "存在" if module.get("symbols", {}).get(symbol) else "缺失"
                    print(f"    符号 {symbol}：{state}")
            if summary["problems"]:
                for problem in summary["problems"]:
                    print(f"  问题：{problem}")
            print(f"结论：{'verified' if summary.get('ok') else 'failed'}")
    finally:
        if args.keep:
            print(f"\nkept work directory: {work_root}")
        else:
            shutil.rmtree(work_root, ignore_errors=True)

    failed = [item for item in summaries if not item.get("ok")]
    print(f"\n证据目录：{output_dir}")
    if failed:
        print(f"验证失败：{[item['name'] for item in failed]}")
        return EXIT_FAILED
    print(f"验证通过：{[item['name'] for item in summaries]}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))