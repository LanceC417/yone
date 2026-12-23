#!/usr/bin/env bash
# Offline, loopback-only S5 named-tcp-v1 C ABI demonstration (Proposed candidate).
#
# Requires bash on macOS (the platform supported by the independent C host link
# runner). It builds the real yone-ffi static library with --locked --offline in
# an isolated Cargo target directory, runs the Rust exported-C-ABI regression and
# the independent C11 host (linked from include/yone.h against libyone_ffi.a).
# The host starts only its own ephemeral origin, HTTP CONNECT proxy and SOCKS5
# proxy on the loopback interface. No real proxy, credential, DNS, or network
# service is contacted and nothing is installed.
#
# Paths are located relative to this script and the repository; the isolated
# target defaults under /tmp and the public log under the ignored .local tree.
# Both may be overridden with the environment variables named below. Only a
# passing, sanitized public transcript is published to the log directory, and
# only after its pass markers and final audit succeed. Synthetic credential
# material, its derived Basic credentials, local home paths, and generic local
# absolute toolchain/temp paths are redacted; the raw capture is removed
# regardless of status.
set -uo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
delivery_root=$(dirname -- "$repo_dir")
target_dir="${YONE_S5_CARGO_TARGET_DIR:-/tmp/yone-s5-candidate-target}"
log_dir="${YONE_S5_DEMO_LOG_DIR:-$repo_dir/.local/s5-delivery-20261222/progress/s5_named_demo}"

case "$target_dir" in /*) ;; *) echo "YONE_S5_CARGO_TARGET_DIR must be absolute" >&2; exit 2 ;; esac
case "$log_dir" in /*) ;; *) echo "YONE_S5_DEMO_LOG_DIR must be absolute" >&2; exit 2 ;; esac
for tool in cargo cc sh python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "missing required local tool: $tool" >&2
        exit 2
    fi
done
if [ ! -f "$repo_dir/crates/yone-ffi/tests/c_host/s5_named_contract.c" ] \
    || [ ! -f "$repo_dir/crates/yone-ffi/tests/c_host/run_s5_named.sh" ] \
    || [ ! -f "$repo_dir/crates/yone-ffi/include/yone.h" ]; then
    echo "run this script from the repository root (missing C host or header)" >&2
    exit 2
fi

mkdir -p "$log_dir"
chmod 700 "$log_dir"
public_log="$log_dir/public-transcript.log"
raw_log=$(mktemp "$log_dir/.raw.XXXXXX")
sanitized_tmp=$(mktemp "$log_dir/.sanitized.XXXXXX")
trap 'rm -f "$raw_log" "$sanitized_tmp"' EXIT HUP INT TERM
chmod 600 "$raw_log" "$sanitized_tmp"
build_dir="$log_dir/c-host-build"
mkdir -p "$build_dir"

run_demo() {
    echo "== stage 1/3: build exported C ABI static archive (locked, offline, isolated target) =="
    CARGO_TARGET_DIR="$target_dir" CARGO_NET_OFFLINE=true \
        cargo build --locked --offline -p yone-ffi --lib || return $?
    echo
    echo "== stage 2/3: exported-ABI Rust integration regression =="
    CARGO_TARGET_DIR="$target_dir" CARGO_NET_OFFLINE=true \
        cargo test --locked --offline -p yone-ffi --test s5_named_ffi -- --nocapture || return $?
    echo
    echo "== stage 3/3: C11 host linked from yone.h and the built static archive =="
    CARGO_TARGET_DIR="$target_dir" S5_C_HOST_KEEP_BUILD_DIR="$build_dir" \
        sh "$repo_dir/crates/yone-ffi/tests/c_host/run_s5_named.sh" "$target_dir" || return $?
    echo
    echo "== demo result: PASS (candidate evidence; not an accepted public contract) =="
}

{
    echo "Yone S5 B3 offline named-tcp-v1 C ABI demonstration"
    echo "Candidate code under test (Proposed; not the accepted baseline)"
    echo "Started (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Scope: loopback-only synthetic endpoints; no external network"
    echo
} >"$raw_log"
if { run_demo; } >>"$raw_log" 2>&1; then
    demo_rc=0
else
    demo_rc=$?
fi
{
    echo "Finished (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Exit status: $demo_rc"
} >>"$raw_log"

# Never publish a failed demonstration, even if its output happened to be safe.
if [ "$demo_rc" -ne 0 ]; then
    echo "s5_named_demo: demonstration failed; no transcript was published" >&2
    exit "$demo_rc"
fi

# A zero exit status is not sufficient evidence: require both fixed pass
# markers before sanitization or publication. Check the private capture here;
# only the audited copy is ever printed or installed as the public transcript.
if ! grep -q 'test result: ok\. 3 passed; 0 failed' "$raw_log" \
    || ! grep -q 's5_named_contract: 202 checks, 0 failures' "$raw_log"; then
    echo "s5_named_demo: pass markers missing from transcript; no transcript was published" >&2
    exit 1
fi

if ! python3 -B - "$raw_log" "$sanitized_tmp" "$repo_dir" "$target_dir" "$log_dir" <<'PY'
"""Produce and audit the public-safe transcript; never print raw material."""
import base64
import re
import sys

source, destination, repo_dir, target_dir, log_dir = sys.argv[1:6]
with open(source, "r", encoding="utf-8", errors="replace") as handle:
    text = handle.read()

# Compiler and test output can name any of these concrete local paths. Remove
# them before publishing, including the workspace parent directories that a
# home-directory-only redaction would leave behind. Longest/nested first.
for concrete, label in ((log_dir, "<demo-log>"),
                        (target_dir, "<isolated-target>"),
                        (repo_dir, "<repo>")):
    if concrete:
        text = text.replace(concrete, label)

# Synthetic fixtures from the candidate tests, never real credentials. Both the
# individual tokens and the wire encodings that a proxy would see are forbidden
# in the public transcript.
users = ["s5-u-http-SENTINEL-7a91", "s5-u-socks-SENTINEL-b83e"]
passwords = ["s5-p-http-SECRET-4d2c8e", "s5-p-socks-SECRET-95fa10",
             "s5-p-wrong-DO-NOT-LEAK-63b7", "s5-p-socks-wrong-SECRET-c0de1a"]
forbidden = set(users + passwords)
for user in users:
    for password in passwords:
        if (user.startswith("s5-u-http-") != password.startswith("s5-p-http-")):
            continue
        joined = (user + ":" + password).encode("ascii")
        forbidden.add(joined.decode("ascii"))
        forbidden.add(base64.b64encode(joined).decode("ascii"))

# Redact exact known synthetic material first, longest first.
for token in sorted(forbidden, key=len, reverse=True):
    text = text.replace(token, "[REDACTED-SYNTHETIC-CREDENTIAL]")
# Defense in depth for related debug text that may not be in the fixture list.
text = re.sub(r"s5-[up]-[A-Za-z0-9-]*(?:SENTINEL|SECRET|DO-NOT-LEAK)[A-Za-z0-9-]*", "[REDACTED]", text)
text = re.sub(r"(Basic[ \t]+)[A-Za-z0-9+/=]{4,}", r"\1[REDACTED]", text)
# Generic credential-shaped diagnostics: quoted JSON-like values, then bare
# values. Collapse any repeated username/password labels before the value so a
# label-looking word cannot shield the actual value from redaction.
text = re.sub(
    r"""(?i)(["']?(?:password|username)["']?[ \t]*:[ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*')""",
    lambda match: match.group(1) + '"[REDACTED]"',
    text,
)
text = re.sub(
    r"(?i)((?:username|password)[ \t]*:[ \t]*)(?:(?:username|password)[ \t]*:[ \t]*)*[^\s\"']+",
    r"\1[REDACTED]",
    text,
)
# Do not publish the local account's home directory in the public transcript.
text = re.sub(r"/Users/[^/\s]+", "~", text)
# Toolchain, linker, sanitizer and temporary-file diagnostics can name other
# ordinary local absolute paths. Replace those roots too, while leaving URLs
# and the already-substituted candidate placeholders visible.
local_path = re.compile(
    r"(?<![A-Za-z0-9_./:%-])/(?:Applications|Library|opt|private|tmp|usr|var|etc|bin|sbin|Users|Volumes|System|dev)"
    r"(?:/[A-Za-z0-9._@+~%-]+)+/?"
)
text = local_path.sub("<local-path>", text)
# Remove other control bytes except ordinary newline/tab from captured output.
text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)

with open(destination, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(text)

# Audit the exact bytes that are about to be published. On failure the wrapper
# removes the temporary file and publishes nothing from this run.
with open(destination, "r", encoding="utf-8") as handle:
    published = handle.read()
if any(token in published for token in forbidden):
    raise SystemExit("public transcript audit failed: synthetic credential material detected")
if "/Users/" in published or local_path.search(published):
    raise SystemExit("public transcript audit failed: local absolute path detected")
if re.search(r"(?i)\bBasic[ \t]+[A-Za-z0-9+/=]{4,}", published):
    raise SystemExit("public transcript audit failed: unredacted authorization value detected")
if re.search(r"""(?i)["']?(?:password|username)["']?[ \t]*:[ \t]*(?!["']?\[REDACTED\])(?:["'][^"\r\n]*["']|[^\s"']+)""", published):
    raise SystemExit("public transcript audit failed: unredacted credential-shaped field detected")
PY
then
    echo "s5_named_demo: public transcript audit failed; no transcript was published" >&2
    exit 2
fi
chmod 644 "$sanitized_tmp"
# Atomic publish only after the candidate passed both markers and the audit.
if ! mv -f "$sanitized_tmp" "$public_log"; then
    echo "s5_named_demo: could not publish the audited transcript" >&2
    exit 2
fi
trap 'rm -f "$raw_log" "$sanitized_tmp"' EXIT HUP INT TERM
cat "$public_log" || exit 2
echo "s5_named_demo: public transcript saved to $public_log"
exit 0

