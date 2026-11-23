#!/usr/bin/env python3
"""Compare explicit code windows without inferring function bounds or hiding relocations."""

from __future__ import annotations

import argparse
import difflib
from pathlib import Path

from anchor_diff import window_lines
from verify_inpcb_offsets import parse_segments


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-a", required=True, type=Path)
    ap.add_argument("--label-a", required=True)
    ap.add_argument("--kernel-b", required=True, type=Path)
    ap.add_argument("--label-b", required=True)
    ap.add_argument("--func-a", required=True, type=lambda s: int(s, 0))
    ap.add_argument("--func-b", required=True, type=lambda s: int(s, 0))
    ap.add_argument("--size", required=True, type=lambda s: int(s, 0))
    args = ap.parse_args()

    da = args.kernel_a.read_bytes()
    db = args.kernel_b.read_bytes()
    _, _, la = window_lines(da, parse_segments(da), args.func_a, 0, args.size)
    _, _, lb = window_lines(db, parse_segments(db), args.func_b, 0, args.size)
    print("%s: %d instructions (%d B) from %#x" % (
        args.label_a, len(la), args.size, args.func_a))
    print("%s: %d instructions (%d B) from %#x" % (
        args.label_b, len(lb), args.size, args.func_b))
    print("window: %s; external targets and data addresses retained" % (
        "IDENTICAL" if la == lb else "DIFFERS"))
    for line in difflib.unified_diff(lb, la, args.label_b, args.label_a,
                                     lineterm="", n=2):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
