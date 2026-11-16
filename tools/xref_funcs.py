#!/usr/bin/env python3
"""
xref_funcs.py - list the functions of a stripped kernelcache that reference a
given cstring.

The kernelcaches carry no symbol table, but they do carry the `__cstring`
section, and the code points at those strings with the usual adrp/add pair.
`func_names.py` asks the question in one direction ("what is the name of the
function at this address"); this tool asks it in the other one ("which
functions mention this string"), which is what is needed to pair a chunk of
one build with the same chunk of another build: the pair is the one that
references the same strings.

The reference is only accepted when the `add`/`ldr` really uses the register
the `adrp` wrote - an unrelated `add` with a matching low 12 bits would
otherwise produce a false reference.

Usage:
  python tools/xref_funcs.py --kernel kc_22H31.decompressed --label 18.7.1 \
      --kernel kc_22H124.decompressed --label 18.7.2 \
      --string "service_name"
"""

from __future__ import annotations

import argparse
import sys
from array import array
from pathlib import Path
from typing import List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, file_to_vm  # noqa: E402
from kernel_functions import load_index  # noqa: E402

import capstone  # noqa: E402


def string_offsets(data: bytes, needle: str) -> List[int]:
    pat = needle.encode("latin1")
    out: List[int] = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i == -1:
            break
        s = i
        while s > 0 and data[s - 1] != 0:
            s -= 1
        if s not in out:
            out.append(s)
        start = i + 1
    return out


def refs_to(data: bytes, segs: List[dict], target_vm: int) -> List[int]:
    """Addresses of the instructions that build `target_vm` from an adrp."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    page = target_vm & ~0xFFF
    lo12 = target_vm & 0xFFF
    out: List[int] = []
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        if len(chunk) < s["filesize"]:
            continue
        base = s["vmaddr"]
        words = array("I")
        words.frombytes(chunk[:len(chunk) - (len(chunk) % 4)])
        if sys.byteorder != "little":
            words.byteswap()
        hits = []
        for i, w in enumerate(words):
            if w & 0x9F000000 != 0x90000000:
                continue
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            if ((base + i * 4) & ~0xFFF) + (imm << 12) == page:
                hits.append(i)
        if not hits:
            continue
        for i in hits:
            lo = max(0, i - 1) * 4
            hi = min(len(chunk), (i + 12) * 4)
            for ins in md.disasm(chunk[lo:hi], base + lo):
                if ins.address != base + i * 4:
                    continue
                dst = ins.operands[0].reg
                for nxt in md.disasm(chunk[lo + (ins.address - base - lo) + 4:
                                            hi], ins.address + 4):
                    t = None
                    if nxt.mnemonic == "add" and len(nxt.operands) == 3:
                        if nxt.operands[1].reg != dst:
                            continue
                        t = page + nxt.operands[2].imm
                    elif nxt.mnemonic == "ldr" and len(nxt.operands) == 2:
                        m = nxt.operands[1]
                        if m.type != capstone.arm64.ARM64_OP_MEM:
                            continue
                        if m.mem.base != dst:
                            continue
                        t = page + m.mem.disp
                    if t is None:
                        continue
                    if t & 0xFFF == lo12:
                        out.append(ins.address)
                    break
                break
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--string", required=True)
    ap.add_argument("--max-refs", type=int, default=40)
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        segs = parse_segments(data)
        idx = load_index(path)
        hits = string_offsets(data, args.string)
        print(f"\n=== {label} ({path.name}): {len(hits)} string(s) {args.string!r}")
        for off in hits:
            vm = file_to_vm(segs, off)
            if vm is None:
                continue
            refs = refs_to(data, segs, vm)
            print(f"  string at {vm:#x}: {len(refs)} xref(s)")
            seen: Set = set()
            for addr in refs[:args.max_refs]:
                span = idx.span_of(addr)
                if span is None or span in seen:
                    continue
                seen.add(span)
                print(f"    function {span[0]:#x}-{span[1]:#x} "
                      f"({span[1] - span[0]} bytes)  xref at {addr:#x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
