#!/usr/bin/env python3
"""
func_census.py - the mitigation metric on *real* function boundaries.

`decision_census.py` counts guards per translation unit, but it inherited the
megaspans of the old splitter: one "function" of 19 KB in `ip_input.c` is a
region, not a function, and a guard count over a region cannot be attributed
to any code.

This tool works on the function index of `kernel_functions.py` (`bl` targets,
`pacibsp` prologues, post-`ret` entries), so every guard belongs to a named
function span.  For every translation unit it then

  * counts guards and comparisons per build,
  * aligns the two builds' function lists by their instruction *shape*
    (mnemonics with every immediate masked, so a register or constant
    rewrite does not break the alignment),
  * reports every aligned pair whose guard sequence actually differs, with
    the exact guard-level diff,
  * reports functions that exist in one build only.

Optionally it takes a handler address per build (`--handler LABEL=0xADDR`)
and reports whether the function that contains that address - for the
ICMP6_FILTER dispatcher, the code path the exploit actually uses - is one of
the changed ones.

Usage:
  python tools/func_census.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --anchor ip_input.c --anchor uipc_socket.c \
      --handler 18.7.1=0xfffffff008227470 \
      --handler 18.7.8=0xfffffff00822c2a8
"""

from __future__ import annotations

import argparse
import difflib
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from diff_classify import canonical_form, decisions, normalize, shape_form  # noqa: E402
from kernel_functions import FunctionIndex, load_index  # noqa: E402
from kernel_tu_diff import tu_functions  # noqa: E402

GUARD_MNEMS = {"cbz", "cbnz", "tbz", "tbnz"}
COMPARE_MNEMS = {"cmp", "cmn", "tst", "ccmp", "ccmn"}


def is_guard(mnem: str) -> bool:
    return mnem in GUARD_MNEMS or (mnem.startswith("b.") and mnem != "b.adr")


def is_compare(mnem: str) -> bool:
    return mnem in COMPARE_MNEMS


def split_decisions(func: dict) -> Tuple[tuple, tuple]:
    guards, compares = [], []
    for d in func["decisions"]:
        mnem = d.split(" ", 1)[0]
        if is_guard(mnem):
            guards.append(mnem)
        elif is_compare(mnem):
            compares.append(mnem)
    return tuple(guards), tuple(compares)


def function_record(idx: FunctionIndex, start: int, end: int) -> Optional[dict]:
    lines = idx.disasm(start, end)
    if not lines:
        return None
    rel = canonical_form(normalize(lines, start, end))
    shape = shape_form(rel)
    return {
        "start": start,
        "end": end,
        "lines": lines,
        "rel": rel,
        "shape": shape,
        "rel_text": "\n".join(rel),
        "shape_text": "\n".join(shape),
        "decisions": decisions(rel),
    }


def tu_records(idx: FunctionIndex, data: bytes, segs: List[dict],
               anchor: str, margin: int) -> Optional[Tuple[List[dict], int, int]]:
    tu = tu_functions(data, segs, anchor, margin)
    if tu is None:
        return None
    out = []
    for st, en in idx.functions_in(tu["lo"], tu["hi"]):
        rec = function_record(idx, st, en)
        if rec is not None:
            out.append(rec)
    return out, tu["lo"], tu["hi"]


def align(a: List[dict], b: List[dict]) -> List[Tuple[Optional[dict], Optional[dict]]]:
    """Pair the functions of two builds by shape.

    A shape is the instruction sequence with every immediate masked, so a
    changed constant does not break the pairing; a genuinely changed
    instruction stream shows up as an insertion or a deletion.
    """
    sm = difflib.SequenceMatcher(a=[f["shape_text"] for f in a],
                                 b=[f["shape_text"] for f in b],
                                 autojunk=False)
    pairs: List[Tuple[Optional[dict], Optional[dict]]] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for ia, jb in zip(range(i1, i2), range(j1, j2)):
                pairs.append((a[ia], b[jb]))
        elif tag == "replace" and (i2 - i1) == (j2 - j1):
            for ia, jb in zip(range(i1, i2), range(j1, j2)):
                pairs.append((a[ia], b[jb]))
        else:
            for ia in range(i1, i2):
                pairs.append((a[ia], None))
            for jb in range(j1, j2):
                pairs.append((None, b[jb]))
    return pairs


def guard_diff(gfa: tuple, gfb: tuple) -> List[str]:
    return list(difflib.unified_diff(list(gfa), list(gfb), lineterm="", n=2))


def guard_mnems(recs: List[dict]) -> Counter:
    """Multiset of the guard mnemonics of a whole translation unit.

    This is the metric that survives a change of the function boundaries:
    a check that moves from one function to another, or a function that gets
    split in two by a moved tail call, leaves this counter untouched.  Only a
    check that was added, removed or flipped in polarity changes it.
    """
    out: Counter = Counter()
    for rec in recs:
        for line in rec["lines"]:
            mnem = line.split(": ", 1)[1].split(" ", 1)[0] if ": " in line else ""
            if is_guard(mnem):
                out[mnem] += 1
    return out


def compare_mnems(recs: List[dict]) -> Counter:
    out: Counter = Counter()
    for rec in recs:
        for line in rec["lines"]:
            mnem = line.split(": ", 1)[1].split(" ", 1)[0] if ": " in line else ""
            if is_compare(mnem):
                out[mnem] += 1
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", action="append", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--handler", action="append", default=[],
                    help="LABEL=0xADDRESS, the exploit path to watch")
    ap.add_argument("--max-report", type=int, default=20)
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    handlers: Dict[str, int] = {}
    for h in args.handler:
        lab, _, addr = h.partition("=")
        handlers[lab] = int(addr, 16)

    idxs = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] indexing {path.name} ...", flush=True)
        idxs.append(load_index(path))
        print(f"[{label}] {len(idxs[-1])} function starts", flush=True)

    print("\n=== exploit path ===")
    handler_spans: Dict[str, Tuple[int, int]] = {}
    for idx, label in zip(idxs, labels):
        if label not in handlers:
            continue
        addr = handlers[label]
        span = idx.span_of(addr)
        if span is None:
            print(f"  {label}: {addr:#x} is not inside any function")
            continue
        handler_spans[label] = span
        print(f"  {label}: {addr:#x} -> function {span[0]:#x}-{span[1]:#x} "
              f"({span[1] - span[0]} bytes)")

    summary = []
    for anchor in args.anchor:
        sides = []
        blobs = []
        for idx, path, label in zip(idxs, args.kernel, labels):
            data = path.read_bytes()
            segs = __import__("verify_inpcb_offsets").parse_segments(data)
            recs = tu_records(idx, data, segs, anchor, args.margin)
            if recs is None:
                print(f"[{label}] anchor {anchor!r} has no code xref")
                return 1
            sides.append(recs)
            blobs.append((data, segs))
            print(f"[{label}] {anchor}: {len(recs[0])} functions", flush=True)

        (a, alo, ahi), (b, blo, bhi) = sides
        lo = max(alo, blo)
        hi = min(ahi, bhi)
        ga = Counter()
        gb = Counter()
        ta = tc = tb = tcb = 0
        for f in a:
            g, c = split_decisions(f)
            ga[g] += 1
            ta += len(g)
            tc += len(c)
        for f in b:
            g, c = split_decisions(f)
            gb[g] += 1
            tb += len(g)
            tcb += len(c)

        print(f"\n[{anchor}] functions {len(a)} vs {len(b)}")
        print(f"[{anchor}] GUARDS  {labels[0]}={ta}  {labels[1]}={tb}  "
              f"{'SAME' if ta == tb else 'DIFFERENT'}")
        print(f"[{anchor}] COMPARES {labels[0]}={tc}  {labels[1]}={tcb}  "
              f"{'SAME' if tc == tcb else 'DIFFERENT'}")
        same_multiset = (ga == gb)
        print(f"[{anchor}] guard sequence multiset identical: "
              f"{'YES' if same_multiset else 'NO'}")

        # translation-unit level: the multiset of guard mnemonics survives a
        # change of the function boundaries, a per-function count does not
        mna = guard_mnems(a)
        mnb = guard_mnems(b)
        cna = compare_mnems(a)
        cnb = compare_mnems(b)
        guard_multiset_same = (mna == mnb)
        compare_multiset_same = (cna == cnb)
        print(f"[{anchor}] GUARD multiset identical: "
              f"{'YES' if guard_multiset_same else 'NO'}")
        if not guard_multiset_same:
            for mnem, n in (mna - mnb).items():
                print(f"    -{labels[0]} only: {mnem} x{n}")
            for mnem, n in (mnb - mna).items():
                print(f"    +{labels[1]} only: {mnem} x{n}")
        print(f"[{anchor}] COMPARE multiset identical: "
              f"{'YES' if compare_multiset_same else 'NO'}")
        if not compare_multiset_same:
            for mnem, n in (cna - cnb).items():
                print(f"    -{labels[0]} only: {mnem} x{n}")
            for mnem, n in (cnb - cna).items():
                print(f"    +{labels[1]} only: {mnem} x{n}")

        pairs = align(a, b)
        changed = []
        for fa, fb in pairs:
            if fa is None or fb is None:
                continue
            gfa, _ = split_decisions(fa)
            gfb, _ = split_decisions(fb)
            if gfa != gfb:
                changed.append((fa, fb, gfa, gfb))
        only_a = [fa for fa, fb in pairs if fb is None]
        only_b = [fb for fa, fb in pairs if fa is None]

        for fa, fb, gfa, gfb in changed[:args.max_report]:
            kind = "GUARD COUNT" if len(gfa) != len(gfb) else "POLARITY"
            print(f"    [{kind}] {labels[0]} {fa['start']:#x} "
                  f"-> {labels[1]} {fb['start']:#x}  "
                  f"({fa['end'] - fa['start']}B/{fb['end'] - fb['start']}B)")
            for line in guard_diff(gfa, gfb):
                print("        " + line)
        if len(changed) > args.max_report:
            print(f"    ... {len(changed) - args.max_report} more changed "
                  f"functions")
        for fa in only_a[:args.max_report]:
            print(f"    [ONLY {labels[0]}] {fa['start']:#x} "
                  f"({fa['end'] - fa['start']}B)")
        for fb in only_b[:args.max_report]:
            print(f"    [ONLY {labels[1]}] {fb['start']:#x} "
                  f"({fb['end'] - fb['start']}B)")
        print(f"[{anchor}] aligned functions with a changed guard sequence: "
              f"{len(changed)}")
        print(f"[{anchor}] functions only in {labels[0]}: {len(only_a)}; "
              f"only in {labels[1]}: {len(only_b)}")

        # is the exploit's own handler among the changed ones?
        for label, span in handler_spans.items():
            for fa, fb, gfa, gfb in changed:
                if label == labels[0] and fa["start"] != span[0]:
                    continue
                if label == labels[1] and fb["start"] != span[0]:
                    continue
                print(f"[{anchor}] *** the {label} handler function "
                      f"{span[0]:#x} IS among the changed functions")
        summary.append((anchor, ta, tb, tc, tcb, guard_multiset_same,
                        compare_multiset_same, len(changed)))

    print("\n=== summary ===")
    verdict = True
    for anchor, ta, tb, tc, tcb, gsame, csame, nchanged in summary:
        flag = "OK" if (ta == tb and tc == tcb and gsame and csame) else "CHANGED"
        if flag != "OK":
            verdict = False
        print(f"{anchor:18s} guards {ta} vs {tb}   compares {tc} vs {tcb}"
              f"   guard multiset {'identical' if gsame else 'DIFFERENT'}"
              f"   compare multiset {'identical' if csame else 'DIFFERENT'}"
              f"   changed functions {nchanged}   -> {flag}")
    print("VERDICT:", "no check added or removed in any listed translation "
          "unit" if verdict else "a check changed - inspect the functions above")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
