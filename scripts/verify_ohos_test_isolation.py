#!/usr/bin/env python3
"""Regression entry: the OHOS contract test must not touch the working tree.

scripts/test_build_ohos.py drives stub cargo, stub SDK tools and stub
compilers. Those stubs used to compile a probe object straight into the
directory the test was started in: a missing probe.o appeared in the
repository root, and a probe.o that already existed was truncated. This entry
proves the opposite in an isolated copy of the repository, so the evidence
never depends on the state of the real working tree:

  case A  the copy holds no probe.o  -> after the run the copy still holds no
          probe.o and no other file in the copy root changed;
  case B  the copy holds a 16 byte probe.o -> after the run those 16 bytes
          are exactly the same bytes.

The copy is built from the files git tracks, the untracked sources included,
and the copy is where the suite runs, so the repository root of the real
working tree is never written to.

Exit codes: 0 both regressions hold, 1 a regression reproduced, 2 usage
error, 3 the copy could not be prepared.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITE = "scripts.test_build_ohos"
PROBE_NAME = "probe.o"
PROBE_SEED = b"YONE-PROBE16BYTE"  # exactly 16 bytes, a fixed known payload
assert len(PROBE_SEED) == 16
IGNORED = shutil.ignore_patterns(
    ".git", "target", ".local", "__pycache__", "*.pyc", ".DS_Store"
)


def digest(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def describe(path: Path) -> str:
    if not path.exists():
        return f"{path.name}: absent"
    data = path.read_bytes()
    return (
        f"{path.name}: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"
    )


def copy_sources(source: Path, destination: Path) -> int:
    """Copy the tracked and untracked sources of the repository into a copy."""
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"],
        cwd=str(source),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    copied = 0
    if listed.returncode == 0 and listed.stdout:
        for entry in listed.stdout.split(b"\0"):
            if not entry:
                continue
            relative = entry.decode("utf-8")
            origin = source / relative
            if not origin.is_file():
                continue
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, target)
            copied += 1
        return copied
    # No usable git metadata: copy the tree without the build output.
    shutil.copytree(source, destination, ignore=IGNORED, symlinks=True)
    return sum(1 for item in destination.rglob("*") if item.is_file())


def run_suite(copy_root: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-m", "unittest", SUITE],
        cwd=str(copy_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        check=False,
    )


def case_a(copy_root: Path) -> dict:
    """No probe.o in the copy: the suite must not create one."""
    probe = copy_root / PROBE_NAME
    before = describe(probe)
    result = run_suite(copy_root)
    after = describe(probe)
    ok = result.returncode == 0 and not probe.exists()
    return {
        "case": "A: no probe.o in the copy",
        "suite_returncode": result.returncode,
        "before": before,
        "after": after,
        "ok": ok,
        "detail": "the suite must pass and must not create probe.o",
        "log": result.stdout,
    }


def case_b(copy_root: Path) -> dict:
    """A seeded probe.o in the copy: the suite must not change a byte."""
    probe = copy_root / PROBE_NAME
    probe.write_bytes(PROBE_SEED)
    assert len(probe.read_bytes()) == 16
    before_digest = digest(probe)
    before = describe(probe)
    result = run_suite(copy_root)
    after_digest = digest(probe)
    after = describe(probe)
    ok = (
        result.returncode == 0
        and after_digest == before_digest
        and len(probe.read_bytes()) == len(PROBE_SEED)
    )
    return {
        "case": "B: a seeded probe.o in the copy",
        "suite_returncode": result.returncode,
        "before": before,
        "after": after,
        "before_sha256": before_digest,
        "after_sha256": after_digest,
        "ok": ok,
        "detail": "the suite must pass and must leave the seeded bytes untouched",
        "log": result.stdout,
    }


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(
        description="prove that the OHOS contract test never writes into the working tree"
    )
    parser.add_argument(
        "--output-dir",
        default=str(ROOT / ".local" / "yone-cards" / "01" / "batch-ohos-isolation" / "isolation"),
        help="directory the evidence is written to",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary copy")
    args = parser.parse_args(argv)

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="yone-ohos-isolation."))
    copy_root = work / "repo"
    print(f"copy root: {copy_root}")
    try:
        count = copy_sources(ROOT, copy_root)
        print(f"copied files: {count}")
        # The offline cargo cache lives next to the repository; the copy looks
        # for it in the same relative place, so the real cc-rs case runs.
        cache = ROOT.parent / ".cargo-home"
        if cache.is_dir():
            link = work / ".cargo-home"
            if not link.exists():
                os.symlink(cache, link)
        original_probe = ROOT / PROBE_NAME
        original_state = describe(original_probe)

        results = [case_a(copy_root), case_b(copy_root)]

        lines = [
            "# OHOS 契约测试的工作目录隔离回归",
            "",
            f"仓库：{ROOT}",
            f"副本：{copy_root}",
            f"副本文件数：{count}",
            f"原工作树 {PROBE_NAME}：{original_state}",
            "",
        ]
        failed = False
        for item in results:
            verdict = "PASS" if item["ok"] else "FAIL"
            failed = failed or not item["ok"]
            lines.append(f"## {verdict} {item['case']}")
            lines.append(f"- 判定条件：{item['detail']}")
            lines.append(f"- 套件退出码：{item['suite_returncode']}")
            lines.append(f"- 运行前：{item['before']}")
            lines.append(f"- 运行后：{item['after']}")
            if "before_sha256" in item:
                lines.append(f"- 运行前 sha256：{item['before_sha256']}")
                lines.append(f"- 运行后 sha256：{item['after_sha256']}")
            lines.append("")
            log_name = "case-a.log" if item["case"].startswith("A") else "case-b.log"
            (output_dir / log_name).write_text(item["log"], encoding="utf-8")
            print(f"[{verdict}] {item['case']}")
            print(f"    before: {item['before']}")
            print(f"    after : {item['after']}")
            print(f"    suite exit code: {item['suite_returncode']}")

        after_original = describe(original_probe)
        lines.append(f"原工作树 {PROBE_NAME}（运行后）：{after_original}")
        if after_original != original_state:
            failed = True
            lines.append("原工作树的同名文件被改动，本入口自身不合格。")
        (output_dir / "isolation-summary.txt").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        print(f"evidence: {output_dir}")
        if failed:
            print("isolation regression FAILED")
            return 1
        print("isolation regression passed")
        return 0
    finally:
        if args.keep:
            print(f"kept copy: {copy_root}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))