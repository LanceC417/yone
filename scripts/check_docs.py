#!/usr/bin/env python3
"""Structural documentation gate. Semantic and translation review remain human work."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
PAIR_NAMES = [("README.md", "README.zh-CN.md"), ("CONTRIBUTING.md", "CONTRIBUTING.zh-CN.md")]
TICK = chr(96)
FENCE_RE = re.compile(r"^ {0,3}((" + TICK + r"){3,}|~{3,})(.*)$")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))[ \t]*#*[ \t]*$")
LINK_RE = re.compile(r"!?\[([^\]]*)\]\(([^)\n]+)\)")
INLINE_CODE_RE = re.compile(TICK + r"[^" + TICK + r"\n]*" + TICK)
REPO_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./-])((?:crates|scripts|reports|docs|configs|tests|testing)/[A-Za-z0-9_.@+-]+(?:/[A-Za-z0-9_.@+-]+)*/?)")
ROOT_FILE_RE = re.compile(r"(?<![A-Za-z0-9_./-])(Cargo\.toml|Cargo\.lock|README(?:\.zh-CN)?\.md|CONTRIBUTING(?:\.zh-CN)?\.md)(?![A-Za-z0-9_.-])")
C_HEADER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]+/)*yone\.h)(?![A-Za-z0-9_.-])")
PUBLIC_C_HEADER = "crates/yone-ffi/include/yone.h"
DOCUMENTED_PLACEHOLDERS = frozenset({
    "docs/en/adr/NNNN-short-title.md",
    "docs/zh-CN/adr/NNNN-short-title.md",
})
IDS_RE = {
    "architecture": re.compile(r"\bARC-INV-\d{2}\b"),
    "compatibility": re.compile(r"\bY-P\d{2}\b"),
    "testing": re.compile(r"\bTS-\d{2}\b|\bR[0-3]\b|\bT\d\b"),
    "test-foundation": re.compile(r"\bQF-\d{2}\b"),
    "import": re.compile(r"\b(?:CH|SH|F)-\d{2}\b|\bIM[123]\b"),
    "adr": re.compile(r"\bADR-\d{4}\b"),
}
errors: list[str] = []
counts: Counter[str] = Counter()


def fail(rel: str, message: str) -> None:
    errors.append(f"{rel}: {message}")


def public_files() -> tuple[dict[str, str], dict[str, str]]:
    en, zh = DOCS / "en", DOCS / "zh-CN"
    if not en.is_dir() or not zh.is_dir():
        errors.append("docs/en and docs/zh-CN must both exist")
        return {}, {}
    left = {p.relative_to(en).as_posix(): p for p in en.rglob("*.md")}
    right = {p.relative_to(zh).as_posix(): p for p in zh.rglob("*.md")}
    for name in sorted(left.keys() - right.keys()):
        fail(f"docs/en/{name}", "missing official Chinese translation")
    for name in sorted(right.keys() - left.keys()):
        fail(f"docs/zh-CN/{name}", "missing authoritative English peer")
    for name in sorted(left.keys() & right.keys()):
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)*\.md", name):
            fail(f"docs/{name}", "public documentation path must be a lowercase ASCII slug")
    return left, right


def inspect_markdown(path: Path, rel: str) -> dict:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    headings: list[tuple[int, str]] = []
    anchors: set[str] = set()
    slug_counts: Counter[str] = Counter()
    table_rows = 0
    mermaid = 0
    fences: list[tuple[str, int, int]] = []
    in_fence = False
    fence_char, fence_len, fence_start = "", 0, 0
    outside: list[str] = []
    for number, line in enumerate(lines, 1):
        match = FENCE_RE.match(line)
        if match:
            marker, info = match.group(1), match.group(3)
            if not in_fence:
                in_fence = True
                fence_char, fence_len, fence_start = marker[0], len(marker), number
                fence_language = info.strip().split()[0].lower() if info.strip() else ""
                if fence_language == "mermaid":
                    mermaid += 1
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info.strip():
                fences.append((fence_char, fence_len, fence_start))
                in_fence = False
                continue
        if in_fence:
            continue
        outside.append(line)
        heading = HEADING_RE.match(line)
        if heading:
            level = len(heading.group(1))
            raw = heading.group(2) or ""
            headings.append((level, raw))
            label = re.sub(r"!\[([^\]]*)\]\([^)]*\)|\[([^\]]*)\]\([^)]*\)", lambda m: m.group(1) or m.group(2) or "", raw)
            label = re.sub(r"<[^>]+>", "", label).replace(TICK, "").strip().lower()
            # GitHub-style anchors for portable headings: unicode letters/numbers, hyphen, underscore; spaces become hyphens.
            slug = "".join(ch for ch in label if ch in "-_ " or ch.isalnum()).replace(" ", "-")
            count = slug_counts[slug]
            anchors.add(slug if count == 0 else f"{slug}-{count}")
            slug_counts[slug] += 1
            continue
        if re.match(r"^\s*\|", line) and not re.match(r"^\s*\|[\s:|-]+\|\s*$", line):
            table_rows += 1
    if in_fence:
        fail(rel, f"unclosed code fence opened at line {fence_start}")
    body = "\n".join(outside)
    if "\t" in text:
        fail(rel, "tab character in Markdown (use spaces)")
    for number, line in enumerate(lines, 1):
        if line.rstrip() != line:
            fail(rel, f"trailing whitespace at line {number}")
    plain = INLINE_CODE_RE.sub("", body)
    plain = re.sub(r"<!--.*?-->", "", plain, flags=re.S)
    return {"text": text, "lines": lines, "markdown": body, "body": plain, "headings": headings, "anchors": anchors,
            "table_rows": table_rows, "mermaid": mermaid}


def check_links(rel: str, path: Path, doc: dict, adapters: dict[str, dict]) -> None:
    for match in LINK_RE.finditer(doc["body"]):
        dest = match.group(2).strip()
        if dest.startswith("<") and dest.endswith(">"):
            dest = dest[1:-1]
        elif re.search(r"\s[\"'][^\"']*[\"']$", dest):
            dest = re.sub(r"\s[\"'][^\"']*[\"']$", "", dest)
        parts = urlsplit(dest)
        if parts.scheme in {"http", "https", "mailto"}:
            counts["external links (not fetched)"] += 1
            continue
        if parts.scheme or dest.startswith("//"):
            fail(rel, f"unsupported link scheme: {dest}")
            continue
        shown = match.group(1).strip()
        counts["local links"] += 1
        target = path if not parts.path else (path.parent / unquote(parts.path)).resolve()
        try:
            target.relative_to(ROOT.resolve())
        except ValueError:
            fail(rel, f"link escapes repository: {dest}")
            continue
        if not target.is_file():
            fail(rel, f"broken local link: {dest} (from label '{shown}')")
            continue
        if parts.fragment and target.suffix == ".md":
            target_rel = target.relative_to(ROOT.resolve()).as_posix()
            target_doc = adapters.get(target_rel)
            if target_doc is None:
                fail(rel, f"anchor target is not a checked public document: {dest}")
            elif unquote(parts.fragment) not in target_doc["anchors"]:
                fail(rel, f"missing heading anchor: {dest} for label '{shown}'")
            else:
                counts["anchored links checked"] += 1


def check_pair(relbase: str, en_rel: str, zh_rel: str, en: dict, zh: dict) -> None:
    for rel, doc, other in ((en_rel, en, zh_rel), (zh_rel, zh, en_rel)):
        lines = doc["lines"]
        first = next((line for line in lines if line.strip()), "")
        switch = first.strip()
        parent = (ROOT / rel).parent
        expected = (parent / Path(other).name).resolve() if not rel.startswith("docs/") else (ROOT / other).resolve()
        if "|" in switch and "](" in switch:
            anchor = re.search(r"\]\(([^)]+)\)", switch)
            if not anchor:
                fail(rel, "language switch has no target")
            elif (parent / anchor.group(1)).resolve() != expected:
                fail(rel, f"language switch points to {anchor.group(1)}, expected counterpart {other}")
            else:
                counts["explicit language switches"] += 1
        else:
            fail(rel, "first nonblank line must be the counterpart language switch")
    eh = [h for h, _ in en["headings"]]
    zh_h = [h for h, _ in zh["headings"]]
    if eh != zh_h:
        fail(relbase, f"heading count/level inventory differs: en={dict(Counter(eh))}, zh={dict(Counter(zh_h))}")
    for metric, ev, zv in (("table rows", en["table_rows"], zh["table_rows"]), ("Mermaid diagrams", en["mermaid"], zh["mermaid"])):
        if ev != zv:
            fail(relbase, f"{metric} differ: en={ev}, zh={zv}; bilateral tables/diagrams are required")
    pattern = IDS_RE.get(Path(relbase).stem)
    if pattern is None:
        for part in Path(relbase).parts:
            if part in IDS_RE:
                pattern = IDS_RE[part]
    if pattern is not None:
        ei, zi = set(pattern.findall(en["text"])), set(pattern.findall(zh["text"]))
        if ei != zi:
            fail(relbase, f"stable identifiers differ: only en={sorted(ei-zi)}, only zh={sorted(zi-ei)}")
        else:
            counts["stable IDs per pair"] += len(ei)
        bad_id_re = re.compile(r"(?:ARC[－—–‐]INV|Y[－—–‐]P|TS[－—–‐]\d|QF[－—–‐]\d)[^\s]*")
        for rel, text in ((en_rel, en["text"]), (zh_rel, zh["text"])):
            bad = bad_id_re.findall(text)
            if bad:
                fail(rel, f"non-ASCII punctuation in stable identifier: {bad[:3]}")


def check_repo_paths(rel: str, doc: dict, root: Path = ROOT) -> None:
    """Check prose and inline-code repository paths outside fenced examples."""
    markdown = doc["markdown"]
    resolved_root = root.resolve()
    for match in C_HEADER_PATH_RE.finditer(markdown):
        reference = match.group(1).rstrip(".,;:!?")
        if "/" not in reference:
            continue
        if reference != PUBLIC_C_HEADER:
            fail(rel, f"stale or noncanonical public C header path: {reference}; expected {PUBLIC_C_HEADER}")
            continue
        header = resolved_root / PUBLIC_C_HEADER
        try:
            header.resolve().relative_to(resolved_root)
        except ValueError:
            fail(rel, f"public C header path escapes repository: {reference}")
            continue
        if not header.is_file():
            fail(rel, f"missing public C header referenced by documentation: {reference}")
            continue
        counts["public C header references checked"] += 1
    inline_ranges = [span.span() for span in INLINE_CODE_RE.finditer(markdown)]
    for match in REPO_PATH_RE.finditer(markdown):
        reference = match.group(1).rstrip(".,;:!?")
        if reference.endswith("/yone.h"):
            continue  # Checked above against the canonical public C header.
        if reference in DOCUMENTED_PLACEHOLDERS:
            counts["documented path placeholders"] += 1
            continue
        in_inline_code = any(start <= match.start() < end for start, end in inline_ranges)
        target = root / reference
        try:
            target.resolve().relative_to(resolved_root)
        except ValueError:
            fail(rel, f"repository path escapes documentation root: {reference}")
            continue
        # Unquoted prose uses slashes for alternatives ("read/write or
        # tests/documentation", "crates/protocols/security"). Only treat a
        # plain-text token as a path when it exists or has a file suffix;
        # inline-code tokens are always deliberate path references.
        looks_like_file = bool(re.search(r"/[^/]+\.[A-Za-z0-9_]+/?$", reference))
        if not in_inline_code and not target.exists() and not looks_like_file:
            continue
        if not target.exists():
            fail(rel, f"documentation references missing repository path: {reference}")
            continue
        counts["repository paths checked"] += 1
    for match in ROOT_FILE_RE.finditer(markdown):
        reference = match.group(1)
        if not (root / reference).is_file():
            fail(rel, f"documentation references missing root file: {reference}")
            continue
        counts["root file references checked"] += 1


# Compose private account markers at runtime so this gate does not match itself.
PRIVATE_MARKERS = ("link" + "sc", "Bor" + "bo", "Clash" + "H", "deepseek-" + "harness")
PRIVATE_MARKER_PATTERNS = tuple(re.escape(marker) for marker in PRIVATE_MARKERS)
LOCAL_ENDPOINT_PATTERN = r"https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)"
PUBLIC_SOURCE_FORBIDDEN_PATTERNS = (
    r"/Users/[A-Za-z0-9_.-]+", r"/home/[A-Za-z0-9_.-]+", r"[A-Z]:\\Users\\",
    *PRIVATE_MARKER_PATTERNS,
)
DOC_FORBIDDEN_PATTERNS = PUBLIC_SOURCE_FORBIDDEN_PATTERNS + (LOCAL_ENDPOINT_PATTERN, r"\bm0\d{4}\b")
ALLOWED_FIXTURE_ACCOUNTS = frozenset({"demo-account-zw9", "someone"})
SYNTHETIC_ACCOUNT_RE = re.compile(r"(?:/Users/|/home/)([A-Za-z0-9_.-]+)")


def hygiene(rel: str, doc: dict) -> None:
    forbidden = DOC_FORBIDDEN_PATTERNS
    for pattern in forbidden:
        match = re.search(pattern, doc["text"], flags=re.I if pattern not in {re.escape(marker) for marker in PRIVATE_MARKERS[1:3]} else 0)
        if match:
            fail(rel, f"non-public/local context matched documentation hygiene rule: {match.group(0)}")
    for number, line in enumerate(doc["lines"], 1):
        if re.search(r"</?(?:script|iframe|object|embed)\b", line, re.I) and re.match(r"^\s*(?:</?(?:script|iframe|object|embed))", line, re.I):
            fail(rel, f"unsafe active content at line {number}")


def hygiene_public_sources(root: Path | None = None) -> None:
    """Extend public-context hygiene to crate READMEs and repository scripts.

    Generic absolute-home fixtures in scripts are allowed only for the two
    explicitly synthetic accounts; real account names and private repository
    markers are rejected. Documentation and crate READMEs use the full rules.
    """
    root = root or ROOT
    checked = 0
    readme_paths = sorted((root / "crates").glob("**/README.md")) if (root / "crates").is_dir() else []
    script_paths = sorted(path for path in (root / "scripts").rglob("*") if path.is_file() and path.suffix in {".py", ".sh"}) if (root / "scripts").is_dir() else []
    for path, patterns, check_home in [(item, PUBLIC_SOURCE_FORBIDDEN_PATTERNS, False) for item in readme_paths] + [(item, PRIVATE_MARKER_PATTERNS, True) for item in script_paths]:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            fail(rel, f"cannot inspect public source hygiene: {error}")
            continue
        checked += 1
        for pattern in patterns:
            flags = 0 if pattern in {re.escape(marker) for marker in PRIVATE_MARKERS[1:3]} else re.I
            match = re.search(pattern, text, flags=flags)
            if match:
                fail(rel, f"non-public/local context matched public source hygiene rule: {match.group(0)}")
        if check_home:
            for match in SYNTHETIC_ACCOUNT_RE.finditer(text):
                if match.group(1) not in ALLOWED_FIXTURE_ACCOUNTS:
                    fail(rel, f"non-public/local context matched public source hygiene rule: {match.group(0)}")
                    break
    counts["public text files hygiene checked"] += checked


def main() -> int:
    en_files, zh_files = public_files()
    adapters: dict[str, dict] = {}
    pairs: list[tuple[str, str, str, dict, dict]] = []
    for name, zh_name in PAIR_NAMES:
        ep, zp = ROOT / name, ROOT / zh_name
        if not ep.is_file() or not zp.is_file():
            fail(f"{name} / {zh_name}", "required root bilingual governance pair missing")
            continue
        e, z = inspect_markdown(ep, name), inspect_markdown(zp, zh_name)
        adapters[name], adapters[zh_name] = e, z
        pairs.append((name, name, zh_name, e, z))
    for name in sorted(en_files.keys() & zh_files.keys()):
        ep, zp = en_files[name], zh_files[name]
        er, zr = f"docs/en/{name}", f"docs/zh-CN/{name}"
        e, z = inspect_markdown(ep, er), inspect_markdown(zp, zr)
        adapters[er], adapters[zr] = e, z
        pairs.append((name, er, zr, e, z))
    if not (ROOT / PUBLIC_C_HEADER).is_file():
        fail(PUBLIC_C_HEADER, "required public C header is missing from the repository")
    for base, er, zr, e, z in pairs:
        counts["paired documents"] += 1
        check_pair(base, er, zr, e, z)
    for rel, doc in sorted(adapters.items()):
        check_links(rel, ROOT / rel, doc, adapters)
        check_repo_paths(rel, doc)
        hygiene(rel, doc)
        counts["headings"] += len(doc["headings"])
        counts["table rows"] += doc["table_rows"]
        counts["Mermaid diagrams"] += doc["mermaid"]
    hygiene_public_sources()
    # zh-CN/test-foundation.md is the authoritative Chinese peer path, not a legacy file.
    legacy = ["architecture.md", "compatibility.md", "ffi.md", "import.md", "roadmap.md", "testing.md", "test-foundation.md"]
    for name in legacy:
        if (DOCS / name).exists():
            fail(f"docs/{name}", "legacy mixed-language normative document still present")
    ignore = ROOT / ".gitignore"
    if not ignore.is_file():
        fail(".gitignore", "missing root ignore rules")
    else:
        entries = [line.strip() for line in ignore.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
        loc = [entry for entry in entries if "local" in entry.lower() and entry != "local.properties"]
        if loc != ["/.local/"]:
            fail(".gitignore", f"expected exactly one root-level local-notes rule '/.local/'; found {loc}")
        if "/target" not in entries and "/target/" not in entries:
            fail(".gitignore", "missing root build-output ignore /target/")
    if errors:
        print(f"Documentation gate FAILED: {len(errors)} issue(s)", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print("Documentation gate passed: " + ", ".join(f"{value} {name}" for name, value in counts.items()))
    print("Scope: file pairing, language switches, local files and anchors, repository path and public C-header existence, balanced fences, bilateral structure/IDs, public-context hygiene; not semantic or translation-quality proof.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
