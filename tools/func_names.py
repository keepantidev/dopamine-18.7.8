#!/usr/bin/env python3
"""
func_names.py - name a stripped kernel function by the strings it references.

The kernelcaches carry no symbol table, but every XNU function that uses
`assert()` keeps its own name: the `__func__` string is emitted into
`__TEXT,__cstring` and the assert path references it with an adrp/add pair.
So a function can be named by looking at the cstrings it points at.

This is the attribution step the census needs: without it, "0xfffffff007f05e04
changed" is a coordinate, with it, "vm_map_enter changed" is a fact.

Usage:
  python tools/func_names.py --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --at 0xfffffff007f05e04 --at 0xfffffff007f1d0e0 [--strings 6]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kernel_functions import FunctionIndex, load_index  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402
from verify_inpcb_offsets import parse_segments  # noqa: E402

import capstone  # noqa: E402

HEX_RE = re.compile(r"#(0x[0-9a-f]+)")


def cstring_at(data: bytes, segs: List[dict], vm: int, limit: int = 96) -> Optional[str]:
    off = vm_to_file(segs, vm)
    if off is None:
        return None
    end = data.find(b"\x00", off, off + limit)
    if end == -1:
        return None
    raw = data[off:end]
    if not raw:
        return None
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return None


def referenced_strings(data: bytes, segs: List[dict], start: int,
                       end: int) -> List[Tuple[int, str]]:
    """Cstrings that the code in [start, end) points at.

    The adrp/add pairing only counts when the `add`/`ldr` really uses the
    register the `adrp` wrote: an unrelated `add` with a matching low 12 bits
    would otherwise produce a false reference.
    """
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    off = vm_to_file(segs, start)
    if off is None:
        return []
    blob = data[off:off + (end - start)]
    insns = list(md.disasm(blob, start))
    out: List[Tuple[int, str]] = []
    seen = set()
    for i, ins in enumerate(insns):
        if ins.mnemonic != "adrp" or len(ins.operands) < 2:
            continue
        dst = ins.operands[0].reg
        page = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
        for nxt in insns[i + 1:i + 11]:
            if nxt.mnemonic == "add" and len(nxt.operands) == 3:
                src = nxt.operands[1].reg
                if src != dst:
                    continue
                target = page + nxt.operands[2].imm
            elif nxt.mnemonic == "ldr" and len(nxt.operands) == 2:
                mem = nxt.operands[1]
                if mem.type != capstone.arm64.ARM64_OP_MEM:
                    continue
                if mem.mem.base != dst:
                    continue
                target = page + mem.mem.disp
            else:
                continue
            s = cstring_at(data, segs, target)
            if s is None:
                continue
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_./:$-]{2,}", s):
                continue
            if s in seen:
                continue
            seen.add(s)
            out.append((target, s))
            break
    return out


def looks_like_symbol(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{3,}", s)) and "_" in s


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--label", default=None)
    ap.add_argument("--at", action="append", required=True,
                    help="address inside the function to name")
    ap.add_argument("--strings", type=int, default=10,
                    help="how many strings to print per function")
    args = ap.parse_args(argv)

    path = args.kernel
    label = args.label or path.name
    data = path.read_bytes()
    segs = parse_segments(data)
    idx: FunctionIndex = load_index(path)
    print(f"[{label}] {len(idx)} function starts", flush=True)

    for raw in args.at:
        addr = int(raw, 16)
        span = idx.span_of(addr)
        if span is None:
            print(f"{addr:#x}: not inside a function")
            continue
        start, end = span
        strings = referenced_strings(data, segs, start, end)
        names = [s for _, s in strings if looks_like_symbol(s)]
        print(f"\n{addr:#x} -> function {start:#x}-{end:#x} "
              f"({end - start} bytes)")
        if names:
            print(f"  likely name: {names[0]}")
        for target, s in strings[:args.strings]:
            print(f"  {target:#x}: {s}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
