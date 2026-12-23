#!/bin/sh
# Real loopback traffic regression for the Yone public C ABI.
# Compiles the stdin/stdout C11 host against the real static archive, then
# lets the Python stdlib oracle drive synthetic loopback origins and clients.
#
# Prerequisites (no downloads or external network):
#   cargo build --offline --locked -p yone-ffi --lib
# Usage on macOS:
#   sh crates/yone-ffi/tests/c_host/run_real_flow.sh /absolute/path/to/target
# Optional: YONE_REAL_FLOW_RACE_ROUNDS=64 (positive integer, one round per race)
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 /absolute/path/to/cargo-target-directory" >&2
    exit 2
fi
target_dir=$1
case "$target_dir" in
    /*) ;;
    *) echo "target directory must be an absolute path: $target_dir" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != "Darwin" ]; then
    echo "this runner currently provides only the macOS link command" >&2
    exit 2
fi

rounds=${YONE_REAL_FLOW_RACE_ROUNDS:-64}
case "$rounds" in
    ''|*[!0-9]*) echo "YONE_REAL_FLOW_RACE_ROUNDS must be a positive integer" >&2; exit 2 ;;
esac
if [ "$rounds" -lt 1 ] 2>/dev/null; then
    echo "YONE_REAL_FLOW_RACE_ROUNDS must be a positive integer" >&2
    exit 2
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
crate_dir=$(CDPATH= cd -- "$script_dir/../.." && pwd)
archive="$target_dir/debug/libyone_ffi.a"
if [ ! -f "$archive" ]; then
    echo "missing $archive; build yone-ffi --lib with this target directory first" >&2
    exit 2
fi

build_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-real-flow-host.XXXXXX")
trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic -pthread \
    -I "$crate_dir/include" \
    "$script_dir/real_flow_host.c" "$archive" \
    -o "$build_dir/real_flow_host" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm
${PYTHON:-python3} "$script_dir/real_flow_orchestrator.py" \
    --host "$build_dir/real_flow_host" \
    --race-rounds "$rounds"
