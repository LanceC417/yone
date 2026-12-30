#!/bin/sh
# Independent C11 host-control consumer against the real static archive.
# Uses only the public include/yone.h and synthetic loopback configuration.
set -eu
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [absolute/cargo-target-directory]" >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
crate_dir=$(CDPATH= cd -- "$script_dir/../.." && pwd)
target_dir=${1:-"${CARGO_TARGET_DIR:-/tmp/yone-host-control-c-target}"}
case "$target_dir" in
    /*) ;;
    *) echo "target directory must be an absolute path: $target_dir" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != "Darwin" ]; then
    echo "this host-control C consumer currently provides only the macOS link command" >&2
    exit 2
fi
timeout_seconds=${HOST_CONTROL_C_TIMEOUT_SECONDS:-90}
case "$timeout_seconds" in
    ''|*[!0-9]*)
        echo "HOST_CONTROL_C_TIMEOUT_SECONDS must be a positive integer" >&2
        exit 2
        ;;
esac
if [ "$timeout_seconds" -lt 1 ]; then
    echo "HOST_CONTROL_C_TIMEOUT_SECONDS must be a positive integer" >&2
    exit 2
fi
archive="$target_dir/debug/libyone_ffi.a"
if [ ! -f "$archive" ]; then
    echo "missing $archive; run the cargo build command in the header first" >&2
    exit 2
fi
if [ -n "${HOST_CONTROL_C_KEEP_BUILD_DIR:-}" ]; then
    build_dir=$HOST_CONTROL_C_KEEP_BUILD_DIR
    mkdir -p "$build_dir"
    cleanup=0
else
    build_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-host-control-c.XXXXXX")
    cleanup=1
fi
if [ "$cleanup" -eq 1 ]; then
    trap 'rm -rf "$build_dir"' EXIT HUP INT TERM
fi
echo "host_control_consumer: linking real static archive $archive"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic \
    -I "$crate_dir/include" \
    "$script_dir/host_control_consumer.c" "$script_dir/contract_json.c" "$archive" \
    -o "$build_dir/host_control_consumer" \
    -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -liconv -lm -lpthread

# Whole-scenario outer watchdog: covers fixture threads, FFI calls and teardown
# in case a regression hangs anywhere inside the consumer process.
timeout_marker="$build_dir/host_control_consumer.watchdog_timeout"
rm -f "$timeout_marker"
"$build_dir/host_control_consumer" &
consumer_pid=$!
(
    sleep "$timeout_seconds"
    : > "$timeout_marker" 2>/dev/null || exit 0
    kill -TERM "$consumer_pid" 2>/dev/null || exit 0
    sleep 2
    kill -KILL "$consumer_pid" 2>/dev/null || true
) &
watchdog_pid=$!
consumer_status=0
wait "$consumer_pid" || consumer_status=$?
kill "$watchdog_pid" 2>/dev/null || true
wait "$watchdog_pid" 2>/dev/null || true
if [ -f "$timeout_marker" ]; then
    echo "host_control_consumer: outer watchdog timed out after ${timeout_seconds}s" >&2
    consumer_status=124
fi
exit "$consumer_status"
