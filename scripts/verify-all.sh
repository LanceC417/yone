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

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CACHE=$(CDPATH= cd -- "$ROOT/.." && pwd)/.cargo-home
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
SUMMARY="$LOG_DIR/summary.txt"
: > "$SUMMARY"

# The acceptance toolchains are pinned exactly; a mutable "stable" alias is not
# an acceptance version.
DEV_TOOLCHAIN=${YONE_DEV_TOOLCHAIN:-1.95.0}
MSRV_TOOLCHAIN=${YONE_MSRV_TOOLCHAIN:-1.88.0}
TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/target"}
export CARGO_TARGET_DIR="$TARGET_DIR"

FAILED=0
UNVERIFIED=0
INCOMPLETE=0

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
  record "$name" "UNVERIFIED" "$reason"
  UNVERIFIED=1
}

incomplete() {
  name=$1
  reason=$2
  selected "$name" || return 0
  record "$name" "INCOMPLETE" "$reason"
  INCOMPLETE=1
}

have_toolchain() {
  rustup run "$1" rustc --version >/dev/null 2>&1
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

# The mutation campaign is executed for real and its report is reused by the
# Q0 gate below instead of running the same campaign twice.
run_step mutation-campaign python3 -B "$ROOT/scripts/q0_mutation.py" \
  --output "$ROOT/reports/mutation-smoke.json"
if [ -f "$ROOT/reports/mutation-smoke.json" ]; then
  cp "$ROOT/reports/mutation-smoke.json" "$LOG_DIR/mutation-smoke.json"
fi

if selected q0-gates; then
  q0_log="$LOG_DIR/q0-gates.log"
  if YONE_MUTATION_REPORT_PATH="$ROOT/reports/mutation-smoke.json" \
     python3 "$ROOT/scripts/q0_report.py" --output "$LOG_DIR/q0-report.json" > "$q0_log" 2>&1; then
    q0_status=$(python3 -B -c "
import json
print(json.load(open('$LOG_DIR/q0-report.json', encoding='utf-8'))['status'])
")
    case "$q0_status" in
      verified) record q0-gates "PASS" "$q0_log" ;;
      incomplete) incomplete q0-gates "Q0 has not exited; $q0_log" ;;
      *) record q0-gates "FAIL" "status=$q0_status $q0_log"; FAILED=1 ;;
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
  for entry in run.sh run_real_flow.sh run_s5_named.sh run_s5_named_properties.sh run_full_v2_contract.sh; do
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
  run_step ohos-sdk-build-and-link-probe env CARGO_TARGET_DIR="$LOG_DIR/ohos-target" \
    sh "$ROOT/scripts/build-ohos.sh" --offline
  # The spaced-path regression is a real build against a real SDK reached
  # through a path that contains spaces.
  run_step ohos-sdk-spaced-path-regression python3 -B -m unittest \
    scripts.test_build_ohos
else
  unverified ohos-sdk-build-and-link-probe "no OHOS native SDK at $SDK"
  unverified ohos-sdk-spaced-path-regression "no OHOS native SDK at $SDK"
fi

echo
echo "verify-all summary ($SUMMARY):"
sed 's/^/  /' "$SUMMARY"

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
echo "verify-all: all layers passed"