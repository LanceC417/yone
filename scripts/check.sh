#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CACHE=$(CDPATH= cd -- "$ROOT/.." && pwd)/.cargo-home
if [ -d "$CACHE" ]; then export CARGO_HOME="$CACHE"; fi
cargo fmt --all --manifest-path "$ROOT/Cargo.toml" -- --check
python3 "$ROOT/scripts/check_toolchain.py"
cargo clippy --workspace --all-targets --locked --manifest-path "$ROOT/Cargo.toml" -- -D warnings
cargo test --workspace --locked --manifest-path "$ROOT/Cargo.toml" -q
