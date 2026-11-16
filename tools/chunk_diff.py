#!/usr/bin/env python3
"""
chunk_diff.py - instruction-level diff of two code chunks in two builds.

`func_census.py` reports *that* a chunk changed; this tool shows *what*
changed, in a relocation-tolerant form: `adrp`/`adr` immediates are dropped,
the `add`/`ldr`/`str` that completes them keeps only the register, and a
branch target becomes an offset while it stays inside the chunk.

Usage:
  python tools/chunk_diff.py --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_22H124.decompressed --label 18.7.2 \
      --pair 0xfffffff007f193f4:0xfffffff007f1d5e4 \
      --pair 0xfffffff007f18e90:0xfffffff007f1d04c
"""

from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from diff_classify import canonical_form  # noqa: E402
from kernel_functions import FunctionIndex, load_index  # noqa: E402
from kernel_tu_diff import normalize  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--pair", action="append", required=True,
                    help="ADDR_A:ADDR_B, one chunk in each build")
    ap.add_argument("--context", type=int, default=4)
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    idxs: List[FunctionIndex] = []
    for path in args.kernel:
        idxs.append(load_index(path))

    for pair in args.pair:
        a_raw, b_raw = pair.split(":")
        a = int(a_raw, 16)
        b = int(b_raw, 16)
        span_a = idxs[0].span_of(a)
        span_b = idxs[1].span_of(b)
        if span_a is None or span_b is None:
            print(f"{pair}: address outside any function")
            continue
        lines_a = canonical_form(normalize(idxs[0].disasm(*span_a), *span_a))
        lines_b = canonical_form(normalize(idxs[1].disasm(*span_b), *span_b))
        print(f"\n=== {labels[0]} {span_a[0]:#x}-{span_a[1]:#x} "
              f"({span_a[1] - span_a[0]}B)  ->  {labels[1]} "
              f"{span_b[0]:#x}-{span_b[1]:#x} ({span_b[1] - span_b[0]}B)")
        diff = list(difflib.unified_diff(lines_a, lines_b, lineterm="", n=args.context))
        if not diff:
            print("  identical")
        for line in diff:
            print("  " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
