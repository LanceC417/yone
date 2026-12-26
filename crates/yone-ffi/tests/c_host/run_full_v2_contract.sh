#!/bin/sh
# Independent C11 full-v2 FFI host contract against the real static archive.
# Uses only public include/yone.h, synthetic loopback bind-address and unused
# loopback/.invalid upstream entries; never dials external networks.
# Build first (offline):
#   CARGO_TARGET_DIR=/absolute/path/to/cargo-target cargo build --offline -p yone-ffi --lib
# Run on macOS:
#   sh crates/yone-ffi/tests/c_host/run_full_v2_contract.sh /absolute/path/to/cargo-target
# FULL_V2_C_HOST_KEEP_BUILD_DIR=/absolute/empty/dir retains the linked binary.
set -eu

if [ "$#" -gt 1 ]; then
    echo "usage: $0 [absolute/cargo-target-directory]" >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
crate_dir=$(CDPATH= cd -- "$script_dir/../.." && pwd)
target_dir=${1:-"${CARGO_TARGET_DIR:-/tmp/yone-full-v2-c-target}"}
case "$target_dir" in
    /*) ;;
    *) echo "target directory must be an absolute path: $target_dir" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != "Darwin" ]; then
    echo "this full-v2 C host runner currently provides only the macOS link command" >&2
    exit 2
fi
archive="$target_dir/debug/libyone_ffi.a"
if [ ! -f "$archive" ]; then
    echo "missing $archive; run the cargo build command in the header first" >&2
    exit 2
fi
if [ -n "${FULL_V2_C_HOST_KEEP_BUILD_DIR:-}" ]; then
    build_dir=$FULL_V2_C_HOST_KEEP_BUILD_DIR
    mkdir -p "$build_dir"
    cleanup=0
else
    build_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-full-v2-c-host.XXXXXX")
    cleanup=1
fi
if [ "$cleanup" -eq 1 ]; then
    trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
fi
echo "full_v2_contract: linking real static archive $archive"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic \
    -I "$crate_dir/include" \
    "$script_dir/full_v2_contract.c" "$script_dir/contract_json.c" "$script_dir/capability_contract.c" "$archive" \
    -o "$build_dir/full_v2_contract" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm -lpthread
"$build_dir/full_v2_contract"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic \
    -I "$crate_dir/include" \
    "$script_dir/capability_mutation_driver.c" "$script_dir/contract_json.c" "$script_dir/capability_contract.c" "$archive" \
    -o "$build_dir/capability_mutation_driver" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm -lpthread
"$build_dir/capability_mutation_driver"
