#!/usr/bin/env python3
"""
handler_census.py - the behaviour of one code path, compared across builds.

The translation-unit census answers "did Apple touch this file".  The
question that matters for the exploit is narrower: *did Apple touch the code
path my exploit uses*.

This tool walks the control flow of a given entry address (the ICMP6_FILTER
dispatcher of `setsockopt`/`getsockopt` in our case) and extracts exactly
the instructions that path can reach:

  * conditional branches  -> the guards of the path
  * comparisons           -> the checks of the path
  * direct calls          -> the functions the path uses
  * the immediate values  -> the constants the path compares against

The walk stops at `ret`, at an indirect branch, and at a tail call (a `b` to
a distant target); calls (`bl`) are recorded but not followed.

Two builds are then compared guard by guard.  A mitigation shows up as an
extra guard or an extra comparison; a rewrite shows up as a changed constant
with the same guard sequence.

Usage:
  python tools/handler_census.py \
      --kernel kc_1871.decompressed --label 18.7.1 --at 0xfffffff008227470 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 --at 0xfffffff00822c2a8 \
      --kernel kc_18710.decompressed --label 18.7.10 --at 0xfffffff00822ccbc
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import vm_to_file  # noqa: E402

import capstone  # noqa: E402

HEX_RE = re.compile(r"#(0x[0-9a-f]+)")
IMM_RE = re.compile(r"#(-?0x[0-9a-f]+|-?\d+)")

GUARD_MNEMS = {"cbz", "cbnz", "tbz", "tbnz"}
COMPARE_MNEMS = {"cmp", "cmn", "tst", "ccmp", "ccmn"}
COND = {"b.eq", "b.ne", "b.hs", "b.lo", "b.hi", "b.ls", "b.ge", "b.gt",
        "b.le", "b.al", "b.nv", "b.vc", "b.vs", "b.mi", "b.pl", "b.ae", "b.dc"}
TAIL_DISTANCE = 0x40
WINDOW = 0x8000


class Insn:
    __slots__ = ("addr", "mnem", "ops")

    def __init__(self, addr: int, mnem: str, ops: str):
        self.addr = addr
        self.mnem = mnem
        self.ops = ops

    def target(self) -> Optional[int]:
        m = HEX_RE.search(self.ops)
        return int(m.group(1), 16) if m else None

    def __repr__(self) -> str:
        return f"{self.addr:#x}: {self.mnem} {self.ops}".strip()


def disassemble_window(data: bytes, segs: List[dict], entry: int,
                       size: int = WINDOW) -> Dict[int, Insn]:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    off = vm_to_file(segs, entry)
    if off is None:
        return {}
    blob = data[off:off + size]
    out: Dict[int, Insn] = {}
    for i in md.disasm(blob, entry):
        out[i.address] = Insn(i.address, i.mnemonic, i.op_str)
    return out


def walk(entry: int, table: Dict[int, Insn]) -> Tuple[List[Insn], List[int], List[int]]:
    """Instructions reachable from `entry`, the calls it makes, the tail calls."""
    seen: set = set()
    calls: List[int] = []
    tails: List[int] = []
    work = [entry]
    while work:
        addr = work.pop()
        while True:
            if addr in seen:
                break
            ins = table.get(addr)
            if ins is None:
                break
            seen.add(addr)
            mnem = ins.mnem
            if mnem == "ret":
                break
            if mnem == "br":
                break
            if mnem == "bl":
                tgt = ins.target()
                if tgt is not None:
                    calls.append(tgt)
                addr += 4
                continue
            if mnem == "b":
                tgt = ins.target()
                if tgt is None:
                    break
                if abs(tgt - ins.addr) > TAIL_DISTANCE:
                    tails.append(tgt)
                    break
                work.append(tgt)
                break
            if mnem in COND or mnem in GUARD_MNEMS:
                tgt = ins.target()
                if tgt is not None:
                    work.append(tgt)
                addr += 4
                continue
            addr += 4
    body = [table[a] for a in sorted(seen)]
    return body, calls, tails


def guards_of(body: List[Insn]) -> List[str]:
    out = []
    for ins in body:
        if ins.mnem in GUARD_MNEMS or (ins.mnem in COND):
            out.append(ins.mnem)
    return out


def compares_of(body: List[Insn]) -> List[str]:
    out = []
    for ins in body:
        if ins.mnem in COMPARE_MNEMS:
            consts = IMM_RE.findall(ins.ops)
            out.append(f"{ins.mnem} {consts[-1] if consts else ''}".strip())
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--at", action="append", required=True,
                    help="entry address per kernel (hex)")
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel) or len(args.at) != len(args.kernel):
        print("error: --label/--at count must match --kernel count",
              file=sys.stderr)
        return 1

    bodies = []
    for path, label, at in zip(args.kernel, labels, args.at):
        entry = int(at, 16)
        data = path.read_bytes()
        segs = parse_segments(data)
        table = disassemble_window(data, segs, entry)
        body, calls, tails = walk(entry, table)
        g = guards_of(body)
        c = compares_of(body)
        bodies.append({"label": label, "entry": entry, "body": body,
                       "guards": g, "compares": c, "calls": calls,
                       "tails": tails})
        print(f"[{label}] entry {entry:#x}: {len(body)} instructions, "
              f"{len(g)} guards, {len(c)} compares, "
              f"{len(calls)} calls, {len(tails)} tail calls")
        if args.show:
            for ins in body:
                print(f"    {ins}")

    print("\n=== guard comparison ===")
    base = bodies[0]
    for other in bodies[1:]:
        print(f"\n[{base['label']} vs {other['label']}]")
        same_g = base["guards"] == other["guards"]
        same_c = base["compares"] == other["compares"]
        print(f"  guards   {'IDENTICAL' if same_g else 'DIFFERENT'} "
              f"({len(base['guards'])} vs {len(other['guards'])})")
        if not same_g:
            for line in difflib.unified_diff(base["guards"], other["guards"],
                                             fromfile=base["label"],
                                             tofile=other["label"],
                                             lineterm="", n=2):
                print("    " + line)
        print(f"  compares {'IDENTICAL' if same_c else 'DIFFERENT'} "
              f"({len(base['compares'])} vs {len(other['compares'])})")
        if not same_c:
            for line in difflib.unified_diff(base["compares"], other["compares"],
                                             fromfile=base["label"],
                                             tofile=other["label"],
                                             lineterm="", n=2):
                print("    " + line)
        print(f"  calls   {len(base['calls'])} vs {len(other['calls'])}")

    print("\nVERDICT:", "the exploited code path is guard-for-guard identical "
          "in every build" if all(
              b["guards"] == base["guards"] and b["compares"] == base["compares"]
              for b in bodies) else "the exploited code path differs - inspect "
          "the diff above")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
