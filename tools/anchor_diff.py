#!/usr/bin/env python3
"""Compare explicit call-anchored windows; prefix matching suggests candidates, not proof."""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import capstone  # noqa: E402

HEX = re.compile(r"#(?:0x[0-9a-fA-F]+|[0-9]+)$")
BRANCHES = ("b", "bl", "cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne", "b.ls",
            "b.hs", "b.lo", "b.hi", "b.mi", "b.pl", "b.ge", "b.lt", "b.gt",
            "b.le", "b.cc", "b.cs", "b.cond")


def disasm(data: bytes, vmaddr: int, size: int) -> List[Tuple[int, str, str]]:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    if size <= 0 or size % 4 or vmaddr % 4 or len(data) < size:
        raise ValueError("instruction window must be nonempty, aligned and fully backed by bytes")
    out = []
    for ins in md.disasm(data[:size], vmaddr):
        out.append((ins.address, ins.mnemonic, ins.op_str))
    if len(out) != size // 4:
        raise ValueError("incomplete instruction window")
    return out


def normalize(insns: List[Tuple[int, str, str]], lo: int, hi: int) -> List[str]:
    out = []
    for addr, mn, ops in insns:
        def repl(m):
            v = int(m.group(0)[1:], 0)
            return "@%+x" % (v - addr) if lo <= v < hi else m.group(0)

        s = HEX.sub(repl, ops) if mn in BRANCHES else ops
        out.append("%-8s %s" % (mn, s))
    return out


def window_lines(data: bytes, segs: List[dict], call: int, pre: int, post: int):
    if pre < 0 or post <= 0 or pre % 4 or post % 4 or call % 4:
        raise ValueError("window offsets must be aligned; pre >= 0 and post > 0")
    lo, hi = call - pre, call + post
    for seg in segs:
        if seg["vmaddr"] <= lo and hi <= seg["vmaddr"] + seg["filesize"]:
            blob = data[seg["fileoff"] + (lo - seg["vmaddr"]):
                        seg["fileoff"] + (hi - seg["vmaddr"])]
            insns = disasm(blob, lo, hi - lo)
            return lo, hi, normalize(insns, lo, hi)
    raise SystemExit("window 0x%x-0x%x not inside one segment" % (lo, hi))


def resolve_by_prefix(SA, SB, f):
    """Find B's counterpart of A's function `f` by longest common prefix.

    The function index over-splits large functions, so the hash match can
    fail even when the code is unchanged.  Comparing the normalized
    instruction lists and taking the longest common prefix finds the
    counterpart even when the index put the boundary elsewhere.
    """
    la = SA.lines_of_start.get(f)
    if not la:
        return None, 0, []
    best, bestn = None, -1
    for g, lb in SB.lines_of_start.items():
        n = 0
        for x, y in zip(la, lb):
            if x != y:
                break
            n += 1
        if n > bestn:
            bestn, best = n, g
        elif n == bestn:
            best = None
    if bestn <= 0:
        return None, 0, []
    lb = SB.lines_of_start.get(best, []) if best is not None else []
    return best, bestn, lb


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel-a", required=True)
    ap.add_argument("--label-a", required=True)
    ap.add_argument("--kernel-b", required=True)
    ap.add_argument("--label-b", required=True)
    ap.add_argument("--call-a", required=True)
    ap.add_argument("--call-b")
    ap.add_argument("--pre", default="0x800")
    ap.add_argument("--post", default="0x200")
    ap.add_argument("--resolve", action="store_true",
                    help="ignore the given call site and pair the functions by "
                         "longest common prefix of their normalized bodies")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    if not args.resolve and args.call_b is None:
        ap.error("--call-b is required unless --resolve is set")

    from verify_inpcb_offsets import parse_segments  # noqa: E402

    def load(path: str):
        p = Path(path)
        data = p.read_bytes()
        segs = parse_segments(data)
        return data, segs

    da, sa = load(args.kernel_a)
    db, sb = load(args.kernel_b)
    ca = int(args.call_a, 0)
    pre, post = int(args.pre, 0), int(args.post, 0)

    if args.resolve:
        from vm_map_gate import load_scan
        SA = load_scan(Path(args.kernel_a))
        SB = load_scan(Path(args.kernel_b))
        g, n, lb = resolve_by_prefix(SA, SB, ca)
        la = SA.lines_of_start.get(ca, [])
        spa = SA.span_of(ca)
        if g is None:
            print("[%s] no candidate in %s" % (args.label_a, args.label_b))
            return
        spb = SB.span_of(g)
        print("[%s -> %s] %s-%s (%d B, %d insn)  <->  %s-%s (%d B, %d insn)" % (
            args.label_a, args.label_b, hex(spa[0]), hex(spa[1]), spa[1] - spa[0], len(la),
            hex(spb[0]), hex(spb[1]), spb[1] - spb[0], len(lb)))
        print("    common prefix: %d insn (%.1f%%); heuristic candidate, not equivalence proof" % (
            n, 100.0 * n / max(len(la), 1)))
        if not args.quiet:
            for line in difflib.unified_diff(lb, la, args.label_b, args.label_a,
                                             lineterm="", n=2):
                print("   " + line)
        return

    cb = int(args.call_b, 0)
    lo_a, hi_a, la = window_lines(da, sa, ca, pre, post)
    lo_b, hi_b, lb = window_lines(db, sb, cb, pre, post)

    anchor = pre // 4
    if not la[anchor].startswith("bl ") or not lb[anchor].startswith("bl "):
        raise SystemExit("specified anchor addresses must both point to bl instructions")
    print("[%s -> %s] call %s <-> %s   window(%d insn): %s" % (
        args.label_a, args.label_b, hex(ca), hex(cb), len(la),
        "IDENTICAL" if la == lb else "DIFFERS"))
    print("external call targets and data addresses retained")
    if not args.quiet:
        for line in difflib.unified_diff(lb, la, args.label_b, args.label_a,
                                         lineterm="", n=3):
            print("   " + line)


if __name__ == "__main__":
    main()
