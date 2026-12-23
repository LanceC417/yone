#!/bin/sh
# Independent C11 regression for the real yone-ffi static library.
# Prerequisites (isolated target directory shown; no network needed):
#   cargo build --offline -p yone-ffi --lib
# Usage on macOS:
#   sh crates/yone-ffi/tests/c_host/run.sh /absolute/path/to/target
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

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
crate_dir=$(CDPATH= cd -- "$script_dir/../.." && pwd)
archive="$target_dir/debug/libyone_ffi.a"
if [ ! -f "$archive" ]; then
    echo "missing $archive; run cargo build --offline -p yone-ffi --lib first" >&2
    exit 2
fi

build_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-c-host.XXXXXX")
trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic \
    -I "$crate_dir/include" \
    "$script_dir/strict_contract.c" "$archive" \
    -o "$build_dir/strict_contract" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm
"$build_dir/strict_contract"
# Preserve the zero-traffic contract above, then exercise real synthetic traffic.
sh "$script_dir/run_real_flow.sh" "$target_dir"
