#!/usr/bin/env python3
"""
struct_offset_census.py - per-translation-unit offset census.

A struct layout change in XNU shows up as a *move* of the small immediates
that index struct fields: `ldr x8, [x19, #0xdc]` becomes `[x19, #0xe0]` when
the field before it grows by eight bytes.  Counting those immediates per
translation unit turns "did this struct move?" into a measurement instead of
an assumption.

For every translation unit the tool tallies every memory operand with a
12-bit displacement (`ldr`/`str`/`ldp`/`stp`/`ldrb`/`strb`/... `[xn, #imm]`),
then compares the two builds:

  * `moved`     - offsets present in A and gone in B (and vice versa)
  * `stable`    - the queried offsets still carry the same reference density

Usage:
  python tools/struct_offset_census.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --anchor task.c [--anchor kern_proc.c] [--probe 0x28 --probe 0xd0]
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_tu_diff import collect, normalize  # noqa: E402

MEM_RE = re.compile(r"\[(?:[a-z]\d+|sp), #(-?(?:0x[0-9a-f]+|\d+))\]")


def census(lines: List[str]) -> Counter:
    c: Counter = Counter()
    for line in lines:
        body = line.split(": ", 1)[1] if ": " in line else line
        if not body.startswith(("ldr", "str", "ldp", "stp", "ldur", "stur")):
            continue
        for m in MEM_RE.finditer(body):
            c[int(m.group(1), 0) & 0xFFF] += 1
    return c


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", action="append", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--probe", action="append", type=lambda v: int(v, 0), default=None,
                    help="offset whose reference density must stay stable")
    ap.add_argument("--top", type=int, default=12, help="how many moved offsets to print")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    for anchor in args.anchor:
        sides = []
        for path, label in zip(args.kernel, labels):
            data = path.read_bytes()
            segs = parse_segments(data)
            c = collect(data, segs, anchor, args.margin)
            if c is None:
                print(f"{label}: anchor {anchor!r} has no code xref")
                return 1
            text: List[str] = []
            for f in c["funcs"]:
                text.extend(normalize(f["lines"], f["start"], f["end"]))
            sides.append(census(text))
            print(f"[{label}] {anchor}: {len(c['funcs'])} functions, "
                  f"{sum(census(text).values())} memory operands, "
                  f"{len(census(text))} distinct offsets")

        a, b = sides
        gone = {o: n for o, n in a.items() if o not in b}
        new = {o: n for o, n in b.items() if o not in a}
        print(f"\n[{anchor}] offsets only in {labels[0]}: {len(gone)}   "
              f"only in {labels[1]}: {len(new)}")
        print("largest movements:")
        for o, n in sorted(gone.items(), key=lambda kv: -kv[1])[:args.top]:
            print(f"   {o:#06x}  x{n:<4} (gone)")
        for o, n in sorted(new.items(), key=lambda kv: -kv[1])[:args.top]:
            print(f"   {o:#06x}  x{n:<4} (new)")

        if args.probe:
            print("probe offsets:")
            for o in args.probe:
                print(f"   {o:#06x}  {labels[0]}={a.get(o, 0):<5} {labels[1]}={b.get(o, 0)}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
