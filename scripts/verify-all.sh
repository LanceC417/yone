#!/usr/bin/env sh
# Strict local verification entry for the Yone kernel.
#
# Every layer is reported separately and never merged into one number:
# formatting, strict lint, the two locked toolchains, the complete Python
# discovery, the documentation and release gates, the toolchain declaration,
# the freshness of the recorded exact-minimum evidence, the real mutation
# campaign, the real Q0 gates, the five C host entries, the two real loopback
# profiles and the conditional OHOS SDK build with its spaced-path regression.
#
# Strict mode (default) exits non-zero when a must-run layer fails, when a layer
# is unverified because a tool is missing, or when recorded evidence is not
# current for this tree. A Q0 report that is merely incomplete (the honest
# "Q0 has not exited" state) is reported as INCOMPLETE and is not a failure of
# this verification. Development mode keeps every diagnostic, runs the
# remaining layers and prints the gaps without hiding them.
#
# usage: scripts/verify-all.sh [--dev] [--only <layer-substring>] [log-directory]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CACHE=$(CDPATH= cd -- "$ROOT/.." && pwd -P)/.cargo-home
if [ -d "$CACHE" ]; then export CARGO_HOME="$CACHE"; fi

DEV=0
ONLY=""
LOG_DIR=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dev) DEV=1 ;;
    --only) shift; ONLY=${1:-} ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) LOG_DIR=$1 ;;
  esac
  shift
done
[ -n "$LOG_DIR" ] || LOG_DIR="$ROOT/.local/verify-all"
mkdir -p "$LOG_DIR"
# Serialize writers to one log directory before any file is created or
# truncated. The lock is an atomic symlink carrying the owner PID. An existing
# lock is never removed by a non-owner: a stale or malformed lock means the
# directory's history is preserved and the caller must choose a fresh
# independent log directory. This avoids a read-then-unconditional-remove race
# in which two contenders both observe the same dead owner and one deletes the
# other's newly acquired lock.
LOCK_FILE="$LOG_DIR/.verify-all.lock"
if ! ln -s "$$" "$LOCK_FILE" 2>/dev/null; then
  LOCK_OWNER=$(readlink "$LOCK_FILE" 2>/dev/null || true)
  case "$LOCK_OWNER" in
    ''|*[!0-9]*) LOCK_OWNER="" ;;
  esac
  if [ -z "$LOCK_OWNER" ]; then
    printf 'verify-all: an unreadable or malformed lock already exists in %s; refusing to overwrite or remove existing evidence; use a new independent log directory\n' \
      "$LOG_DIR" >&2
  elif kill -0 "$LOCK_OWNER" 2>/dev/null; then
    printf 'verify-all: another invocation is already writing to %s (owner %s); refusing to overwrite its evidence; use a new independent log directory\n' \
      "$LOG_DIR" "$LOCK_OWNER" >&2
  else
    printf 'verify-all: a stale lock from inactive process %s exists in %s; refusing to remove unknown locks or overwrite existing evidence; use a new independent log directory\n' \
      "$LOCK_OWNER" "$LOG_DIR" >&2
  fi
  exit 4
fi
release_lock() {
  if [ "$(readlink "$LOCK_FILE" 2>/dev/null || true)" = "$$" ]; then
    rm -f "$LOCK_FILE"
  fi
}
trap release_lock 0
trap 'release_lock; exit 130' HUP INT
trap 'release_lock; exit 143' TERM
SUMMARY="$LOG_DIR/summary.txt"
: > "$SUMMARY"
# Marker for "this run": an artifact older than it is a leftover.
RUN_MARKER="$LOG_DIR/run-start"
: > "$RUN_MARKER"
# Per-run identity for the campaign handoff credential.
RUN_ID="run-$(date +%s)-$$"
export YONE_MUTATION_RUN_ID="$RUN_ID"

# The acceptance toolchains are pinned exactly; a mutable "stable" alias is not
# an acceptance version.
DEV_TOOLCHAIN=${YONE_DEV_TOOLCHAIN:-1.95.0}
MSRV_TOOLCHAIN=${YONE_MSRV_TOOLCHAIN:-1.88.0}
TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/target"}
export CARGO_TARGET_DIR="$TARGET_DIR"
# Controlled R2 features are default-off. Their verification uses a fresh target
# directory per pinned toolchain so it cannot reuse or overwrite the default
# strict build, and both packages' features are exercised together below.
CONTROLLED_FEATURES="yone-runtime/controlled-egress,yone-packet/controlled-nonblocking"
FEATURE_TMP_ROOT=${TMPDIR:-/tmp}
FEATURE_TMP_ROOT=${FEATURE_TMP_ROOT%/}
FEATURE_TARGET_ROOT=${YONE_FEATURE_TARGET_ROOT:-"$FEATURE_TMP_ROOT/yone-verify-feature-targets"}
# Same-host 04+05+06 integration is a dedicated test target, not a filter over
# unrelated suites. The default is the repository's controlled joint suite;
# YONE_FEATURE_JOINT_TARGET lets a clean snapshot select another explicit target.
JOINT_TARGET=${YONE_FEATURE_JOINT_TARGET:-controlled_host_joint}

FAILED=0
UNVERIFIED=0
INCOMPLETE=0
# How many layers this invocation actually ran. A partial selection must never
# be presented as a full verification.
RAN_LAYERS=0

record() {
  printf '%s %s %s\n' "$1" "$2" "$3" >> "$SUMMARY"
  printf '%-34s %-11s %s\n' "$1" "$2" "$3"
}

selected() {
  [ -z "$ONLY" ] && return 0
  case "$1" in
    *"$ONLY"*) return 0 ;;
    *) return 1 ;;
  esac
}

run_step() {
  name=$1
  shift
  selected "$name" || return 0
  RAN_LAYERS=$((RAN_LAYERS + 1))
  log="$LOG_DIR/$name.log"
  if "$@" > "$log" 2>&1; then
    record "$name" "PASS" "$log"
  else
    status=$?
    record "$name" "FAIL" "exit=$status $log"
    FAILED=1
  fi
}

unverified() {
  name=$1
  reason=$2
  selected "$name" || return 0
  RAN_LAYERS=$((RAN_LAYERS + 1))
  record "$name" "UNVERIFIED" "$reason"
  UNVERIFIED=1
}

incomplete() {
  # The caller already counted this layer; counting it here as well would
  # report more layers than actually ran.
  name=$1
  reason=$2
  selected "$name" || return 0
  record "$name" "INCOMPLETE" "$reason"
  INCOMPLETE=1
}

have_toolchain() {
  rustup run "$1" rustc --version >/dev/null 2>&1
}

# Print the dedicated test target this cargo invocation selects, if any.
dedicated_test_target() {
  previous=""
  for argument in "$@"; do
    if [ "$previous" = "--test" ]; then
      printf '%s\n' "$argument"
      return 0
    fi
    previous=$argument
  done
  return 1
}

# A dedicated test target is only evidence when that target itself ran in this
# invocation and the tests its own source declares really executed. The command
# exit code alone cannot tell an empty target, a placeholder, a fully filtered or
# fully ignored run, a missing summary, a substituted target or stale output from
# a real run, so the log is inspected before the layer may be recorded as PASS.
check_dedicated_target_log() {
  python3 -B - "$ROOT" "$1" "$2" "$3" "$RUN_MARKER" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
layer = sys.argv[2]
log_path = Path(sys.argv[3])
target = sys.argv[4]
marker_path = Path(sys.argv[5])

problems = []

try:
    log = log_path.read_text(encoding="utf-8", errors="replace")
except OSError as error:
    print(f"the layer log cannot be read: {error}")
    raise SystemExit(1)

header = f"verify-all: dedicated target {target} for layer {layer} (this invocation)"
if header not in log:
    problems.append("the log was not produced by this invocation")

try:
    if log_path.stat().st_mtime < marker_path.stat().st_mtime:
        problems.append("the log is older than this run and may be stale output")
except OSError:
    problems.append("the log or this run's marker is missing")

if not re.search(r"Running\s+tests/" + re.escape(target) + r"\.rs\b", log):
    problems.append(f"the dedicated target {target} never ran in this log")

test_attribute = re.compile(r"^\s*#\[(?:tokio::)?test\b")
function_line = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def declared_tests(text):
    lines = text.splitlines()
    names = []
    for index, line in enumerate(lines):
        match = function_line.match(line)
        if not match:
            continue
        seen = False
        cursor = index - 1
        while cursor >= 0:
            previous = lines[cursor].strip()
            if previous == "" or previous.startswith("//"):
                cursor -= 1
                continue
            if previous.startswith("#["):
                if test_attribute.match(lines[cursor]):
                    seen = True
                cursor -= 1
                continue
            break
        if seen:
            names.append(match.group(1))
    return names


if target != "controlled_host_joint":
    problems.append(
        f"the feature-joint layer must run controlled_host_joint, not the substituted target {target}"
    )

declared = set()
sources = sorted(root.glob(f"crates/*/tests/{target}.rs"))
expected_source = root / "crates" / "yone-runtime" / "tests" / "controlled_host_joint.rs"
required_unix = {
    "memory_zero_uplink_round_trip_host_never_writes",
    "unix_native_zero_uplink_round_trip_host_never_writes",
    "memory_bidirectional_real_loopback_round_trip",
    "unix_native_bidirectional_real_loopback_round_trip",
    "sustained_one_way_downlink_pressure_still_carries_uplink_reverse_progress",
    "stuck_approval_dispositions_never_reach_peer_and_reattach_new_generation_works",
}
required = required_unix if sys.platform.startswith("linux") or sys.platform == "darwin" else {
    "memory_zero_uplink_round_trip_host_never_writes",
    "memory_bidirectional_real_loopback_round_trip",
    "sustained_one_way_downlink_pressure_still_carries_uplink_reverse_progress",
    "stuck_approval_dispositions_never_reach_peer_and_reattach_new_generation_works",
}
if not sources:
    problems.append(f"no source file declares the dedicated target {target}")
elif sources != [expected_source]:
    problems.append(
        f"the dedicated target {target} must come from {expected_source.name} in yone-runtime only"
    )
else:
    for source in sources:
        text = source.read_text(encoding="utf-8", errors="replace")
        declared.update(declared_tests(text))
        if not re.search(r'#\[cfg\(feature = "controlled-egress"\)\]\s*\n\s*mod enabled\b', text):
            problems.append(
                "the dedicated target does not gate its enabled module on the controlled-egress feature"
            )
        for marker in ("with_controlled_network", "spawn_controlled_loop"):
            if marker not in text:
                problems.append(
                    f"{source.name} does not wire the controlled same-host path ({marker})"
                )
    if not declared:
        problems.append(f"the dedicated target {target} declares no test")
    missing_from_source = sorted(required - declared)
    if missing_from_source:
        problems.append(
            "the dedicated target source is missing required tests: " + ", ".join(missing_from_source)
        )

result_line = re.compile(
    r"^test result:\s*(\w+)\.\s*(\d+) passed;\s*(\d+) failed;\s*(\d+) ignored;"
    r"\s*(\d+) measured;\s*(\d+) filtered out;",
    re.MULTILINE,
)
results = result_line.findall(log)
if not results:
    problems.append("the log carries no test result summary")
total_passed = 0
for _status, passed, failed, ignored, _measured, filtered in results:
    total_passed += int(passed)
    if int(ignored) != 0:
        problems.append(f"{ignored} test(s) were ignored instead of executed")
    if int(filtered) != 0:
        problems.append(f"{filtered} test(s) were filtered out instead of executed")
    if int(failed) != 0:
        problems.append(f"{failed} test(s) failed")
if results and total_passed == 0:
    problems.append("no test passed in this run")

executed = re.findall(r"^test\s+(\S+)\s+\.\.\.\s+(\S+)\s*$", log, re.MULTILINE)
if not executed:
    problems.append("the log shows no executed test")
executed_names = set()
for name, status in executed:
    executed_names.add(name.split("::")[-1])
    if status != "ok":
        problems.append(f"test {name} did not finish ok ({status})")
    if name.split("::")[-1] not in declared:
        problems.append(f"test {name} is not declared by the dedicated target source")
missing_required = sorted(required - executed_names)
if missing_required:
    problems.append(
        "dedicated target did not execute the required controlled tests: "
        + ", ".join(missing_required)
    )
unexpected = sorted(executed_names - required)
if unexpected:
    problems.append(
        "dedicated target executed tests outside the controlled required set: "
        + ", ".join(unexpected)
    )
if executed and total_passed != len(executed):
    problems.append(
        f"the summary reports {total_passed} passed but {len(executed)} test line(s) ran"
    )
if results and total_passed != len(required):
    problems.append(
        f"the summary reports {total_passed} passed but {len(required)} required controlled tests must run"
    )

if problems:
    print("; ".join(dict.fromkeys(problems)))
    raise SystemExit(1)
print("ok")
PY
}
# Run one controlled-feature cargo command with the pinned toolchain in that
# toolchain's dedicated feature target directory. Missing pinned toolchains
# are UNVERIFIED, never silently skipped and never treated as passing.
run_feature_cargo() {
  toolchain=$1
  name=$2
  shift 2
  selected "$name" || return 0
  if ! have_toolchain "$toolchain"; then
    unverified "$name" "toolchain $toolchain is not installed"
    return 0
  fi
  mkdir -p "$FEATURE_TARGET_ROOT"
  dedicated=""
  dedicated=$(dedicated_test_target "$@") || dedicated=""
  if [ -z "$dedicated" ]; then
    run_step "$name" env CARGO_TARGET_DIR="$FEATURE_TARGET_ROOT/$toolchain" \
      cargo "+$toolchain" "$@" --locked --offline --manifest-path "$ROOT/Cargo.toml"
    return 0
  fi
  # A layer that names a dedicated test target must prove that this target ran
  # in this invocation and that its own declared tests really executed; a clean
  # exit code alone is not evidence.
  RAN_LAYERS=$((RAN_LAYERS + 1))
  log="$LOG_DIR/$name.log"
  status=0
  {
    printf 'verify-all: dedicated target %s for layer %s (this invocation)\n' \
      "$dedicated" "$name"
    env CARGO_TARGET_DIR="$FEATURE_TARGET_ROOT/$toolchain" \
      cargo "+$toolchain" "$@" --locked --offline --manifest-path "$ROOT/Cargo.toml" \
      || status=$?
  } > "$log" 2>&1
  if [ "$status" -ne 0 ]; then
    record "$name" "FAIL" "exit=$status $log"
    FAILED=1
    return 0
  fi
  if reason=$(check_dedicated_target_log "$name" "$log" "$dedicated"); then
    record "$name" "PASS" "$log"
  else
    record "$name" "FAIL" "dedicated target evidence rejected: $reason; $log"
    FAILED=1
  fi
}

run_feature_c_host() {
  toolchain=$1
  name="feature-c-host-$toolchain"
  selected "$name" || return 0
  if ! have_toolchain "$toolchain"; then
    unverified "$name" "toolchain $toolchain is not installed"
    return 0
  fi
  run_step "$name" sh "$ROOT/crates/yone-ffi/tests/c_host/run_host_control.sh" \
    "$FEATURE_TARGET_ROOT/$toolchain"
}

echo "verify-all: log directory $LOG_DIR"
echo "verify-all: dev toolchain $DEV_TOOLCHAIN, msrv toolchain $MSRV_TOOLCHAIN"

run_step rustfmt cargo fmt --all --manifest-path "$ROOT/Cargo.toml" -- --check
run_step clippy cargo clippy --workspace --all-targets --locked --offline \
  --manifest-path "$ROOT/Cargo.toml" -- -D warnings

if have_toolchain "$DEV_TOOLCHAIN"; then
  run_step "rust-tests-$DEV_TOOLCHAIN" env RUSTUP_TOOLCHAIN="$DEV_TOOLCHAIN" \
    cargo test --workspace --locked --offline --no-fail-fast --manifest-path "$ROOT/Cargo.toml"
else
  unverified "rust-tests-$DEV_TOOLCHAIN" "toolchain $DEV_TOOLCHAIN is not installed"
fi

if have_toolchain "$MSRV_TOOLCHAIN"; then
  run_step "rust-tests-$MSRV_TOOLCHAIN" env RUSTUP_TOOLCHAIN="$MSRV_TOOLCHAIN" \
    cargo test --workspace --locked --offline --no-fail-fast --manifest-path "$ROOT/Cargo.toml"
else
  unverified "rust-tests-$MSRV_TOOLCHAIN" "toolchain $MSRV_TOOLCHAIN is not installed"
fi

# R2 controlled experiment layers. The workspace run compiles and runs every
# ordinary test plus the controlled-feature tests together under both pinned
# toolchains. Package-isolation runs then prove each feature-bearing package
# directly, without workspace feature unification, and never replace the
# default strict layers above.
for toolchain in "$DEV_TOOLCHAIN" "$MSRV_TOOLCHAIN"; do
  run_feature_cargo "$toolchain" "feature-workspace-$toolchain" test \
    --workspace --features "$CONTROLLED_FEATURES" --no-fail-fast
  run_feature_cargo "$toolchain" "feature-joint-$toolchain" test \
    --workspace --features "$CONTROLLED_FEATURES" --test "$JOINT_TARGET" --no-fail-fast
  run_feature_cargo "$toolchain" "feature-isolation-runtime-$toolchain" test \
    -p yone-runtime --features controlled-egress --no-fail-fast
  run_feature_cargo "$toolchain" "feature-isolation-transport-$toolchain" test \
    -p yone-transport --features controlled-egress --no-fail-fast
  run_feature_cargo "$toolchain" "feature-isolation-dns-$toolchain" test \
    -p yone-dns --features controlled-egress --no-fail-fast
  run_feature_cargo "$toolchain" "feature-isolation-packet-$toolchain" test \
    -p yone-packet --features controlled-nonblocking --no-fail-fast
done

if [ "$(uname -s)" = "Darwin" ]; then
  for toolchain in "$DEV_TOOLCHAIN" "$MSRV_TOOLCHAIN"; do
    run_feature_cargo "$toolchain" "feature-c-archive-$toolchain" build \
      --workspace --lib --features "$CONTROLLED_FEATURES"
    run_feature_c_host "$toolchain"
  done
else
  for toolchain in "$DEV_TOOLCHAIN" "$MSRV_TOOLCHAIN"; do
    unverified "feature-c-host-$toolchain" \
      "the C host runner provides only the macOS link command on $(uname -s)"
  done
fi

run_step python-discovery python3 -B -m unittest discover -s "$ROOT/scripts" -p 'test_*.py'
run_step docs bash "$ROOT/scripts/check-docs.sh"
run_step release-consistency python3 "$ROOT/scripts/check_release.py"

# Declaration correctness and evidence freshness are separate questions: the
# declaration gate must pass, and the recorded exact-minimum evidence must be
# current for this tree rather than valid history for an older one.
run_step toolchain-declaration python3 "$ROOT/scripts/check_toolchain.py"
run_step msrv-evidence-freshness python3 -B -c "
import sys
sys.path.insert(0, '$ROOT/scripts')
import check_toolchain as checker
declared = checker.workspace_rust_version(open('$ROOT/Cargo.toml', encoding='utf-8').read())
state = checker.classify_evidence_freshness(checker.ROOT, declared)
print('evidence freshness:', state['state'], '-', state['reason'])
raise SystemExit(0 if state['state'] == 'current' else 1)
"

# The mutation campaign is executed for real and its fresh report stays in this
# run's log directory. The version controlled reference is only read, never
# overwritten by a verification run: updating it is an explicit generation step.
REFERENCE="$ROOT/reports/mutation-smoke.json"
MUTATION_REPORT="$LOG_DIR/mutation-smoke.json"
MUTATION_STATUS="not-run"
REFERENCE_BEFORE=""
if [ -f "$REFERENCE" ]; then
  REFERENCE_BEFORE=$(shasum -a 256 "$REFERENCE" | cut -d" " -f1)
fi
if selected mutation-campaign; then
  RAN_LAYERS=$((RAN_LAYERS + 1))
  MUTATION_LOG="$LOG_DIR/mutation-campaign.log"
  MUTATION_REASON=""
  if python3 -B "$ROOT/scripts/path_alias.py" "$MUTATION_REPORT" "$REFERENCE" | grep -q "^same$"; then
    MUTATION_REASON="the campaign output would write over the checked-in reference"
  elif python3 -B "$ROOT/scripts/q0_mutation.py" --output "$MUTATION_REPORT" > "$MUTATION_LOG" 2>&1; then
    MUTATION_STATUS="passed"
  else
    MUTATION_STATUS="failed"
    MUTATION_REASON="the campaign did not pass; see $MUTATION_LOG"
  fi
  if [ -n "$REFERENCE_BEFORE" ] && [ -f "$REFERENCE" ]; then
    REFERENCE_AFTER=$(shasum -a 256 "$REFERENCE" | cut -d" " -f1)
    if [ "$REFERENCE_BEFORE" != "$REFERENCE_AFTER" ]; then
      MUTATION_REASON="the checked-in mutation reference was modified by the verification run"
    fi
  fi
  if [ -n "$MUTATION_REASON" ]; then
    record mutation-campaign "FAIL" "$MUTATION_REASON"
    FAILED=1
    if [ "$MUTATION_STATUS" = "passed" ]; then
      MUTATION_STATUS="failed"
    fi
  else
    record mutation-campaign "PASS" "$MUTATION_LOG"
    # The handoff credential is what makes this artifact this round's evidence.
    MUTATION_SHA=$(shasum -a 256 "$MUTATION_REPORT" | cut -d" " -f1)
    cat > "$LOG_DIR/mutation-handoff.json" <<EOF
{
  "schema": "yone.q0.mutation-handoff.v1",
  "run_id": "$RUN_ID",
  "artifact": "mutation-smoke.json",
  "artifact_sha256": "$MUTATION_SHA",
  "campaign_status": "passed"
}
EOF
    export YONE_MUTATION_HANDOFF="$LOG_DIR/mutation-handoff.json"
  fi
fi

if selected q0-gates; then
  RAN_LAYERS=$((RAN_LAYERS + 1))
  q0_log="$LOG_DIR/q0-gates.log"
  # Only an artifact produced by this run may be compared. A leftover report
  # from an earlier run, a failed campaign or a missing file must not be
  # counted as this round's result.
  artifact_state=$(python3 -B "$ROOT/scripts/check_q0_gates.py" \
    --run-artifact "$MUTATION_REPORT" --run-start "$RUN_MARKER" \
    --handoff "${YONE_MUTATION_HANDOFF:-}" \
    --campaign-status "$MUTATION_STATUS" || true)
  case "$artifact_state" in
    OK\|fresh) ;;
    *)
      record q0-gates "FAIL" "no fresh mutation artifact for this run: ${artifact_state#FAIL|}"
      FAILED=1
      q0_log="$LOG_DIR/q0-gates.log"
      printf '%s\n' "$artifact_state" > "$q0_log"
      q0_log="$LOG_DIR/q0-gates.log"
      artifact_state="skipped"
      ;;
  esac
  if [ "$artifact_state" = "skipped" ]; then
    :
  elif YONE_MUTATION_REPORT_PATH="$MUTATION_REPORT" \
     python3 "$ROOT/scripts/q0_report.py" --output "$LOG_DIR/q0-report.json" > "$q0_log" 2>&1; then
    # The top level status alone is not enough: every executed gate must have
    # passed and the static non-claims must be exactly the established ones.
    q0_check=$(python3 -B "$ROOT/scripts/check_q0_gates.py" "$LOG_DIR/q0-report.json" || true)
    case "$q0_check" in
      OK\|*)
        q0_status=${q0_check#OK\|}
        case "$q0_status" in
          verified) record q0-gates "PASS" "$q0_log" ;;
          incomplete) incomplete q0-gates "Q0 has not exited; all executed gates passed; $q0_log" ;;
          *) record q0-gates "FAIL" "status=$q0_status $q0_log"; FAILED=1 ;;
        esac ;;
      *)
        record q0-gates "FAIL" "${q0_check#FAIL\|} $q0_log"
        FAILED=1 ;;
    esac
  else
    record q0-gates "FAIL" "$q0_log"
    FAILED=1
  fi
fi

# The C host entries link the real static archive with the macOS link command.
# run.sh already includes real synthetic traffic, so it is never counted twice.
if [ "$(uname -s)" = "Darwin" ]; then
  run_step ffi-static-archive cargo build --locked --offline -p yone-ffi --lib \
    --manifest-path "$ROOT/Cargo.toml"
  C_HOST="$ROOT/crates/yone-ffi/tests/c_host"
  for entry in run.sh run_real_flow.sh run_s5_named.sh run_s5_named_properties.sh run_full_v2_contract.sh run_host_control.sh; do
    run_step "c-host-$entry" sh "$C_HOST/$entry" "$TARGET_DIR"
  done
else
  unverified c-host-entries "the C host runners provide only the macOS link command on $(uname -s)"
fi

if [ -f "$ROOT/scripts/yone_local_closed_loop.py" ]; then
  run_step closed-loop-named-tcp-v1 python3 "$ROOT/scripts/yone_local_closed_loop.py" \
    --profile named-tcp-v1 --ffi-target "$TARGET_DIR"
  run_step closed-loop-full-v2 python3 "$ROOT/scripts/yone_local_closed_loop.py" \
    --profile full-v2 --ffi-target "$TARGET_DIR"
else
  unverified closed-loop "scripts/yone_local_closed_loop.py is missing"
fi

SDK=${OHOS_SDK_NATIVE_ROOT:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
if [ -d "$SDK/llvm/bin" ]; then
  # The fast contract and parameter tests stay cheap and are named for what
  # they are: they never compile the real SDK.
  run_step ohos-sdk-contract-self-tests python3 -B -m unittest \
    scripts.test_build_ohos
  # The real SDK builds are separate layers with their own evidence. The
  # verifier picks the installed toolchain that actually carries the
  # OpenHarmony target and reports a missing target as unverified.
  for mode in default spaced; do
    if selected "ohos-sdk-real-build-$mode"; then
      RAN_LAYERS=$((RAN_LAYERS + 1))
      ohos_log="$LOG_DIR/ohos-sdk-real-build-$mode.log"
      if python3 -B "$ROOT/scripts/verify_ohos_sdk_build.py" --"$mode" \
           --output-dir "$LOG_DIR/ohos-real-$mode" > "$ohos_log" 2>&1; then
        record "ohos-sdk-real-build-$mode" "PASS" "$ohos_log"
      else
        ohos_status=$?
        if [ "$ohos_status" -eq 3 ]; then
          record "ohos-sdk-real-build-$mode" "UNVERIFIED" "missing SDK or target toolchain; $ohos_log"
          UNVERIFIED=1
        else
          record "ohos-sdk-real-build-$mode" "FAIL" "exit=$ohos_status $ohos_log"
          FAILED=1
        fi
      fi
    fi
  done
else
  unverified ohos-sdk-contract-self-tests "no OHOS native SDK at $SDK"
  unverified ohos-sdk-real-build-default "no OHOS native SDK at $SDK"
  unverified ohos-sdk-real-build-spaced "no OHOS native SDK at $SDK"
fi

echo
echo "verify-all summary ($SUMMARY):"
sed 's/^/  /' "$SUMMARY"
echo "verify-all: $RAN_LAYERS layer(s) ran in this invocation"

if [ "$RAN_LAYERS" -eq 0 ]; then
  echo "verify-all: no layer matched the selection; this run verified nothing and is not a full verification"
  if [ "$DEV" -eq 1 ]; then
    exit 0
  fi
  exit 4
fi
if [ -n "$ONLY" ]; then
  echo "verify-all: scoped verification ($RAN_LAYERS layer(s) ran); this is not a full verification"
fi
if [ "$FAILED" -eq 1 ]; then
  echo "verify-all: FAILED"
  exit 1
fi
if [ "$UNVERIFIED" -eq 1 ]; then
  if [ "$DEV" -eq 1 ]; then
    echo "verify-all: completed in development mode with explicitly reported unverified layers"
    exit 0
  fi
  echo "verify-all: unverified layers present; strict acceptance must not treat them as a pass"
  exit 3
fi
if [ "$INCOMPLETE" -eq 1 ]; then
  echo "verify-all: all runnable layers passed; Q0 itself has not exited"
  exit 0
fi
if [ -n "$ONLY" ]; then
  echo "verify-all: the selected layers passed; the full set was not run"
  exit 0
fi
echo "verify-all: all layers passed"
