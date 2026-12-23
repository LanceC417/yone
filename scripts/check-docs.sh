#!/usr/bin/env bash
# Structural and public-repository documentation gate; run from any directory.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1
exec python3 "$ROOT/scripts/check_docs.py" "$@"
