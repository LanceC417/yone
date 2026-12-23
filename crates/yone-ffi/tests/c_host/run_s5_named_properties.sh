#!/bin/sh
# Independent C11/T05 strict-object regression for the real yone-ffi static library.
# This additive S5 candidate host uses a fixed seed and prints no request bodies,
# dynamic reply text, environment values or credentials.
# Build first with an isolated target directory (no network, no dependency changes):
#   CARGO_TARGET_DIR=/absolute/path/to/cargo-target cargo build --locked --offline -p yone-ffi --lib
# Run on macOS:
#   sh crates/yone-ffi/tests/c_host/run_s5_named_properties.sh /absolute/path/to/cargo-target
# S5_C_HOST_KEEP_BUILD_DIR=/absolute/empty/directory retains the linked binary/evidence.
set -eu

if [ "$#" -gt 1 ]; then
    echo "usage: $0 [absolute/cargo-target-directory]" >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
crate_dir=$(CDPATH= cd -- "$script_dir/../.." && pwd)
target_dir=${1:-"${CARGO_TARGET_DIR:-/tmp/yone-s5-candidate-target}"}
case "$target_dir" in
    /*) ;;
    *) echo "target directory must be an absolute path: $target_dir" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != "Darwin" ]; then
    echo "this B3 properties runner currently provides only the macOS link command" >&2
    exit 2
fi
archive="$target_dir/debug/libyone_ffi.a"
if [ ! -f "$archive" ]; then
    echo "missing $archive; run the cargo build command in the header first" >&2
    exit 2
fi
if [ -n "${S5_C_HOST_KEEP_BUILD_DIR:-}" ]; then
    build_dir=$S5_C_HOST_KEEP_BUILD_DIR
    mkdir -p "$build_dir"
    cleanup=0
else
    build_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-s5-properties-c-host.XXXXXX")
    cleanup=1
fi
if [ "$cleanup" -eq 1 ]; then
    trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
fi
echo "s5_named_properties: linking real static archive $archive"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic \
    -I "$crate_dir/include" \
    "$script_dir/s5_named_properties.c" "$archive" \
    -o "$build_dir/s5_named_properties" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm -lpthread
"$build_dir/s5_named_properties"
