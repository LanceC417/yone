#!/usr/bin/env sh
# Cross-compile the Yone static archive for OHOS AArch64 with the SDK
# toolchain, then link-probe it with the same SDK. A separate host links the
# archive into its own native bridge; this script never writes ArkTS, a HAP or
# host business code, and never sets a compiler globally.
#
# Environment (every value is optional and a caller value is preserved):
#   OHOS_SDK_NATIVE_ROOT                        native SDK root
#   CARGO_TARGET_DIR                            cargo target directory
#   CC_aarch64_unknown_linux_ohos               C compiler for the target
#   CXX_aarch64_unknown_linux_ohos              C++ compiler for the target
#   AR_aarch64_unknown_linux_ohos               archiver for the target
#   CFLAGS_aarch64_unknown_linux_ohos           C flags (ring and other native deps)
#   CXXFLAGS_aarch64_unknown_linux_ohos         C++ flags
#   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER  linker for the target
#   CC_SHELL_ESCAPED_FLAGS                      cc-rs flag parsing; set to 1 by this
#                                               script when a default sysroot flag
#                                               needs shell rules (spaces in path)
#
# Options:
#   --offline    build from the local cargo cache only
#   --no-probe   skip the SDK link probe
set -eu

usage() {
  cat <<'EOF'
usage: scripts/build-ohos.sh [--offline] [--no-probe]
EOF
}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CACHE=$(CDPATH= cd -- "$ROOT/.." && pwd)/.cargo-home
if [ -d "$CACHE" ]; then export CARGO_HOME="$CACHE"; fi

TRIPLE=aarch64-unknown-linux-ohos
OFFLINE=""
PROBE=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE="--offline" ;;
    --no-probe) PROBE=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "build-ohos.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

die() {
  echo "build-ohos.sh: $*" >&2
  exit 1
}

command -v cargo >/dev/null 2>&1 || die "cargo not found in PATH"

SDK=${OHOS_SDK_NATIVE_ROOT:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
[ -d "$SDK" ] || die "OHOS native SDK not found at '$SDK'; set OHOS_SDK_NATIVE_ROOT"
BIN="$SDK/llvm/bin"
SYSROOT="$SDK/sysroot"
[ -d "$BIN" ] || die "SDK toolchain directory missing: '$BIN'"
[ -d "$SYSROOT" ] || die "SDK sysroot missing: '$SYSROOT'"
for tool in "$TRIPLE-clang" "$TRIPLE-clang++" llvm-ar; do
  [ -x "$BIN/$tool" ] || die "missing SDK tool: $BIN/$tool"
done
if [ "$PROBE" -eq 1 ]; then
  [ -x "$BIN/llvm-readelf" ] || die "missing SDK tool: $BIN/llvm-readelf"
fi

# Caller overrides win: only unset variables are filled in. Native dependencies
# such as ring are compiled by the target compiler against the SDK sysroot, not
# by the host compiler.
if [ -z "${CC_aarch64_unknown_linux_ohos:-}" ]; then
  export CC_aarch64_unknown_linux_ohos="$BIN/$TRIPLE-clang"
fi
if [ -z "${CXX_aarch64_unknown_linux_ohos:-}" ]; then
  export CXX_aarch64_unknown_linux_ohos="$BIN/$TRIPLE-clang++"
fi
if [ -z "${AR_aarch64_unknown_linux_ohos:-}" ]; then
  export AR_aarch64_unknown_linux_ohos="$BIN/llvm-ar"
fi
# A sysroot path that contains spaces must reach the compiler as one
# argument. cc-rs splits *FLAGS on whitespace unless CC_SHELL_ESCAPED_FLAGS is
# set, so the default flag is quoted and parsed with shell rules; otherwise the
# path would arrive as "--sysroot=/a", "b", "c/sysroot" and the native
# dependency build fails with an unknown-argument error. The flag is quoted
# only when the path really needs it, so a sysroot without spaces keeps its
# previous form.
SYSROOT_FLAG="--sysroot=$SYSROOT"
case "$SYSROOT" in
  *[[:space:]]*) SYSROOT_FLAG="--sysroot='$SYSROOT'" ;;
esac

if [ -z "${CFLAGS_aarch64_unknown_linux_ohos:-}" ]; then
  export CFLAGS_aarch64_unknown_linux_ohos="$SYSROOT_FLAG"
  FILL_CFLAGS=1
fi
if [ -z "${CXXFLAGS_aarch64_unknown_linux_ohos:-}" ]; then
  export CXXFLAGS_aarch64_unknown_linux_ohos="$SYSROOT_FLAG"
  FILL_CXXFLAGS=1
fi
if [ -z "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER:-}" ]; then
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER="$BIN/$TRIPLE-clang"
fi

# Shell-escaped parsing is only needed by the quoted flag above, and only when
# this script filled a default in. It is set for this process alone: the host
# toolchain and the caller's shell environment stay untouched.
case "$SYSROOT" in
  *[[:space:]]*)
    if [ "${FILL_CFLAGS:-0}" -eq 1 ] || [ "${FILL_CXXFLAGS:-0}" -eq 1 ]; then
      case "${CC_SHELL_ESCAPED_FLAGS:-}" in
        0|false|no)
          die "CC_SHELL_ESCAPED_FLAGS=$CC_SHELL_ESCAPED_FLAGS disables shell-escaped flag parsing, but the SDK sysroot path contains spaces; unset it or set it to 1"
          ;;
      esac
      if [ -z "${CC_SHELL_ESCAPED_FLAGS:-}" ]; then
        export CC_SHELL_ESCAPED_FLAGS=1
      fi
    fi
    ;;
esac

TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/target"}
ARCHIVE="$TARGET_DIR/$TRIPLE/release/libyone_ffi.a"

# shellcheck disable=SC2086
cargo build --manifest-path "$ROOT/Cargo.toml" --release --locked $OFFLINE \
  --target "$TRIPLE" -p yone-ffi

[ -f "$ARCHIVE" ] || die "expected archive missing: $ARCHIVE"
ls -lh "$ARCHIVE"

if [ "$PROBE" -eq 1 ]; then
  probe_dir=$(mktemp -d "${TMPDIR:-/tmp}/yone-ohos-probe.XXXXXX")
  trap 'rm -rf "$probe_dir"' EXIT
  cat > "$probe_dir/probe.c" <<'PROBE'
#include <stdint.h>
#include "napi/native_api.h"
#include "yone.h"

static napi_value abi(napi_env env, napi_callback_info info) {
  (void)info;
  napi_value result = NULL;
  napi_create_uint32(env, yone_abi_version(), &result);
  return result;
}

static napi_value invoke(napi_env env, napi_callback_info info) {
  (void)info;
  char *reply = yone_invoke_json("{\"method\":\"core.info\"}");
  if (reply != NULL) {
    yone_string_free(reply);
  }
  napi_value result = NULL;
  napi_get_undefined(env, &result);
  return result;
}

static napi_value register_exports(napi_env env, napi_value exports) {
  napi_property_descriptor descriptors[] = {
    { "abi", NULL, abi, NULL, NULL, NULL, napi_default, NULL },
    { "invoke", NULL, invoke, NULL, NULL, NULL, napi_default, NULL },
  };
  napi_define_properties(env, exports,
                         sizeof(descriptors) / sizeof(descriptors[0]),
                         descriptors);
  return exports;
}

static napi_module probe_module = {
  .nm_version = 1,
  .nm_flags = 0,
  .nm_filename = NULL,
  .nm_register_func = register_exports,
  .nm_modname = "yoneprobe",
  .nm_priv = NULL,
  .reserved = { 0 },
};

__attribute__((constructor)) void register_yone_probe_module(void) {
  napi_module_register(&probe_module);
}
PROBE

  NAPI_LIB="$SYSROOT/usr/lib/aarch64-linux-ohos/libace_napi.z.so"
  [ -f "$NAPI_LIB" ] || die "missing SDK N-API library: $NAPI_LIB"
  "$BIN/$TRIPLE-clang" --sysroot="$SYSROOT" \
    -I"$ROOT/crates/yone-ffi/include" \
    -L"$SYSROOT/usr/lib/aarch64-linux-ohos" \
    -fPIC -shared -Wl,--no-undefined \
    -o "$probe_dir/libyone_probe.so" \
    "$probe_dir/probe.c" "$ARCHIVE" "$NAPI_LIB" \
    || die "link probe failed"

  "$BIN/llvm-readelf" -h "$probe_dir/libyone_probe.so" > "$probe_dir/header.txt" \
    || die "could not read the link probe header"
  grep -q 'AArch64' "$probe_dir/header.txt" || die "link probe is not AArch64"
  "$BIN/llvm-readelf" -d "$probe_dir/libyone_probe.so" > "$probe_dir/dynamic.txt" \
    || die "could not read the link probe dynamic section"
  sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' "$probe_dir/dynamic.txt" > "$probe_dir/needed.txt"
  echo "probe NEEDED: $(tr '\n' ' ' < "$probe_dir/needed.txt")"
  grep -q '^libace_napi.z.so$' "$probe_dir/needed.txt" \
    || die "link probe does not depend on libace_napi.z.so"
  if grep -q '/' "$probe_dir/needed.txt"; then
    die "link probe depends on a host path"
  fi
  # Symbol identity is read from the linked probe, not from the archive: the
  # SDK's LLVM 15 readers cannot parse objects emitted by a newer rustc, while
  # the probe itself is produced by the SDK linker. --no-undefined already
  # proves the three symbols resolve at link time.
  "$BIN/llvm-readelf" --dyn-syms -W "$probe_dir/libyone_probe.so" > "$probe_dir/dynsyms.txt" \
    || die "could not read the link probe symbol table"
  for symbol in yone_invoke_json yone_string_free yone_abi_version; do
    grep -q " $symbol\$" "$probe_dir/dynsyms.txt" \
      || die "link probe does not export $symbol"
  done
  echo "link probe ok: AArch64, libace_napi.z.so, three exported symbols"
fi
