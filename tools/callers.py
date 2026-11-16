#!/usr/bin/env python3
"""
callers.py - who calls a given function in a stripped kernelcache.

`bl` is a relative 26-bit branch, so the call graph can be read straight out
of the code words without any symbol table.  That is how a function with no
`__func__` string (and therefore no name) can still be attributed: the caller
of a known function is the only one that can be it.

Usage:
  python tools/callers.py --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --of 0xfffffff007f4afd0
"""

from __future__ import annotations

import argparse
import sys
from array import array
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments  # noqa: E402
from kernel_functions import load_index  # noqa: E402


def callers(data: bytes, segs: List[dict], target: int) -> List[int]:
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
        for i, w in enumerate(words):
            if w & 0xFC000000 != 0x94000000:
                continue
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            pc = base + i * 4
            if pc + (imm << 2) == target:
                out.append(pc)
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--label", default=None)
    ap.add_argument("--of", required=True, help="address of the called function")
    args = ap.parse_args(argv)

    path = args.kernel
    label = args.label or path.name
    data = path.read_bytes()
    segs = parse_segments(data)
    idx = load_index(path)
    target = int(args.of, 16)
    hits = callers(data, segs, target)
    print(f"[{label}] {len(hits)} call(s) to {target:#x}")
    seen = set()
    for addr in hits:
        span = idx.span_of(addr)
        if span is None or span in seen:
            continue
        seen.add(span)
        print(f"  caller function {span[0]:#x}-{span[1]:#x} "
              f"({span[1] - span[0]} bytes)  bl at {addr:#x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
