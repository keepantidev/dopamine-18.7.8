#!/usr/bin/env python3
"""
kernel_tu_patchdiff.py - instruction-level diff of one translation unit.

`kernel_tu_sweep.py` tells you *which* translation units differ between two
kernel builds.  This tool tells you *how* one of them differs: it aligns the
functions of the TU between the two builds (by normalized-body hash) and
prints a unified diff of the normalized instruction listing for every
function that changed.

The listing is relocation-tolerant: `adrp`/`adr` immediates are dropped, the
`add`/`ldr`/`str` that completes them keeps only the register, and branch
targets stay as an offset while they remain inside the function.  What is left
is the code itself - so a diff shows real behavioural changes, not address
shuffling.

Usage:
  python tools/kernel_tu_patchdiff.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --anchor vm_map.c [--context 3] [--max-diff 40]
"""

from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_tu_diff import collect, normalize  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--context", type=int, default=3)
    ap.add_argument("--max-diff", type=int, default=40)
    ap.add_argument("--only", default=None, help="show only functions whose name contains this")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    sides = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        segs = parse_segments(data)
        c = collect(data, segs, args.anchor, args.margin)
        if c is None:
            print(f"{label}: anchor {args.anchor!r} has no code xref")
            return 1
        sides.append(c)
        print(f"[{label}] {args.anchor}: span {c['lo']:#x}-{c['hi']:#x}, "
              f"{len(c['funcs'])} functions", flush=True)

    a, b = sides[0], sides[1]
    ha = [f["hash"] for f in a["funcs"]]
    hb = [f["hash"] for f in b["funcs"]]
    sm = difflib.SequenceMatcher(a=ha, b=hb, autojunk=False)

    shown = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if tag == "replace" and (i2 - i1) == (j2 - j1):
            pairs = list(zip(range(i1, i2), range(j1, j2)))
        else:
            pairs = []
        only_a = list(range(i1, i2))[len(pairs):]
        only_b = list(range(j1, j2))[len(pairs):]
        for k, (ia, jb) in enumerate(pairs):
            fa, fb = a["funcs"][ia], b["funcs"][jb]
            if args.only and args.only not in fa["lines"][0]:
                continue
            if shown >= args.max_diff:
                print(f"... (stopping at --max-diff {args.max_diff})")
                return 0
            shown += 1
            print(f"\n=== changed function @ {fa['start']:#x} "
                  f"({fa['end'] - fa['start']}B -> {fb['end'] - fb['start']}B)")
            na = normalize(fa["lines"], fa["start"], fa["end"])
            nb = normalize(fb["lines"], fb["start"], fb["end"])
            for line in difflib.unified_diff(na, nb, fromfile=labels[0], tofile=labels[1],
                                             lineterm="", n=args.context):
                print(line)
        for ia in only_a:
            fa = a["funcs"][ia]
            print(f"\n--- only in {labels[0]}: {fa['start']:#x}-{fa['end']:#x}")
            for line in normalize(fa["lines"], fa["start"], fa["end"]):
                print("    " + line)
        for jb in only_b:
            fb = b["funcs"][jb]
            print(f"\n+++ only in {labels[1]}: {fb['start']:#x}-{fb['end']:#x}")
            for line in normalize(fb["lines"], fb["start"], fb["end"]):
                print("    " + line)
    print(f"\n{shown} changed functions printed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
