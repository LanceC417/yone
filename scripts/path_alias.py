#!/usr/bin/env python3
"""Report whether two paths are the same file or path aliases.

Exit codes: 0 the paths are the same file or aliases, 1 they are different,
2 usage error.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def same_file_or_alias(first: Path, second: Path) -> bool:
    """True when both paths name the same file, directly or through aliases."""
    if os.path.realpath(str(first)) == os.path.realpath(str(second)):
        return True
    if not first.exists() or not second.exists():
        return False
    try:
        first_stat = os.stat(str(first))
        second_stat = os.stat(str(second))
    except OSError:
        return False
    return (first_stat.st_dev, first_stat.st_ino) == (second_stat.st_dev, second_stat.st_ino)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args(argv)
    if same_file_or_alias(args.first, args.second):
        print("same")
        return 0
    print("different")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())