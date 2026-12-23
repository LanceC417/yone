#!/usr/bin/env sh
# Cross-compile the Rust static archive only; a separate host links it into its own native bridge.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CACHE=$(CDPATH= cd -- "$ROOT/.." && pwd)/.cargo-home
if [ -d "$CACHE" ]; then export CARGO_HOME="$CACHE"; fi
SDK=${OHOS_SDK_NATIVE_ROOT:-/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native}
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER="$SDK/llvm/bin/aarch64-unknown-linux-ohos-clang"
cargo build --manifest-path "$ROOT/Cargo.toml" --release --target aarch64-unknown-linux-ohos -p yone-ffi
ls -lh "$ROOT/target/aarch64-unknown-linux-ohos/release/libyone_ffi.a"
