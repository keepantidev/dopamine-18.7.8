#!/usr/bin/env python3
"""
decision_census.py - the mitigation metric: did Apple add or remove a *check*?

`diff_classify.py` compares functions instruction by instruction and reports
what changed.  That is too sensitive for the mitigation question: the
compiler rewrites a guard from `cmp x, #5; b.hi` into `cmp x, #6; b.ls`
without changing what the code decides, and such a rewrite shows up as a
changed function.

What a mitigation does is add or remove a *guard*: one more comparison that
can send a request down a different path.  In arm64 every guard ends in a
conditional branch, so the number of guards is the number of conditional
branches, and that number survives a source rewrite.

For every function of a translation unit this tool extracts

    guards   the conditional branch mnemonics in order
             (b.hi, b.ls, cbz, cbnz, tbz, tbnz, ...)
    compares the comparison mnemonics in order
             (cmp, cmn, tst, ccmp, ccmn)

and reports, per build and per translation unit:

    * the total number of guards and comparisons,
    * the multiset of per-function guard sequences,
    * every function whose guard sequence changed, with the exact
      instruction-level difference.

If the totals are equal and every differing function only differs in the
polarity of a guard (`b.hi` vs `b.ls`) or in the fused form of the same
check, Apple rewrote the code but added no check.

Usage:
  python tools/decision_census.py \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --kernel kc_18710.decompressed --label 18.7.10 \
      --anchor in_pcb.c --anchor ip_input.c
"""

from __future__ import annotations

import argparse
import difflib
import sys
from collections import Counter
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from diff_classify import Kernel, analyse  # noqa: E402

GUARD_MNEMS = {"cbz", "cbnz", "tbz", "tbnz"}
COMPARE_MNEMS = {"cmp", "cmn", "tst", "ccmp", "ccmn"}


def is_guard(mnem: str) -> bool:
    return mnem in GUARD_MNEMS or (mnem.startswith("b.") and mnem != "b.adr")


def is_compare(mnem: str) -> bool:
    return mnem in COMPARE_MNEMS


def split_decisions(func: dict) -> tuple:
    """(guards, compares) of one function, as tuples of mnemonics."""
    guards = []
    compares = []
    for d in func["decisions"]:
        mnem = d.split(" ", 1)[0]
        if is_guard(mnem):
            guards.append(mnem)
        elif is_compare(mnem):
            compares.append(mnem)
    return tuple(guards), tuple(compares)


def census(c: dict) -> tuple:
    guards = Counter()
    compares = Counter()
    total_g = total_c = 0
    for f in c["funcs"]:
        g, cm = split_decisions(f)
        guards[g] += 1
        compares[cm] += 1
        total_g += len(g)
        total_c += len(cm)
    return guards, compares, total_g, total_c


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", action="append", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--brief", action="store_true",
                    help="do not dump the full guard tuples")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    kernels = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] indexing {path.name} ...", flush=True)
        kernels.append(Kernel(path))

    summary = []
    for anchor in args.anchor:
        sides = []
        for k, label in zip(kernels, labels):
            c = analyse(k, anchor, args.margin)
            if c is None:
                print(f"[{label}] anchor {anchor!r} has no code xref")
                return 1
            sides.append(c)
            print(f"[{label}] {anchor}: {len(c['funcs'])} functions", flush=True)

        a, b = sides[0], sides[1]
        ga, ca, tga, tca = census(a)
        gb, cb, tgb, tcb = census(b)
        print(f"\n[{anchor}] GUARDS  {labels[0]}={tga}  {labels[1]}={tgb}  "
              f"{'SAME' if tga == tgb else 'DIFFERENT'}")
        print(f"[{anchor}] COMPARES {labels[0]}={tca}  {labels[1]}={tcb}  "
              f"{'SAME' if tca == tcb else 'DIFFERENT'}")
        same_multiset = (ga == gb)
        print(f"[{anchor}] guard sequence multiset identical: "
              f"{'YES' if same_multiset else 'NO'}")
        summary.append((anchor, tga, tgb, tca, tcb, same_multiset))

        if not same_multiset:
            for seq, n in (ga - gb).items():
                shown = list(seq) if not args.brief else list(seq)[:12]
                tail = " ..." if args.brief and len(seq) > 12 else ""
                print(f"    -{labels[0]} only: {n}x {shown}{tail}")
            for seq, n in (gb - ga).items():
                shown = list(seq) if not args.brief else list(seq)[:12]
                tail = " ..." if args.brief and len(seq) > 12 else ""
                print(f"    +{labels[1]} only: {n}x {shown}{tail}")

        # per function: align by position and report guard count changes
        changed = 0
        for idx, (fa, fb) in enumerate(zip(a["funcs"], b["funcs"])):
            gfa, cfa = split_decisions(fa)
            gfb, cfb = split_decisions(fb)
            if gfa == gfb:
                continue
            changed += 1
            kind = "GUARD COUNT" if len(gfa) != len(gfb) else "polarity"
            print(f"    [{kind}] #{idx} {labels[0]} {fa['start']:#x} "
                  f"-> {labels[1]} {fb['start']:#x}")
            if args.brief:
                print(f"        guards {labels[0]}: {len(gfa)}")
                print(f"        guards {labels[1]}: {len(gfb)}")
                continue
            print(f"        guards {labels[0]}: {list(gfa)}")
            print(f"        guards {labels[1]}: {list(gfb)}")
            if args.show:
                for line in difflib.unified_diff(
                        [d for d in fa["decisions"]],
                        [d for d in fb["decisions"]],
                        fromfile=labels[0], tofile=labels[1],
                        lineterm="", n=2):
                    print("        " + line)
        print(f"[{anchor}] functions with a changed guard sequence: {changed}")
        print()

    print("=== summary ===")
    verdict = True
    for anchor, tga, tgb, tca, tcb, same in summary:
        flag = "OK" if (tga == tgb and tca == tcb and same) else "CHANGED"
        if flag != "OK":
            verdict = False
        print(f"{anchor:18s} guards {tga} vs {tgb}   compares {tca} vs {tcb}"
              f"   multiset {'same' if same else 'diff'}   -> {flag}")
    print("VERDICT:", "no check added or removed in any listed translation "
          "unit" if verdict else "a check changed - inspect the functions above")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
