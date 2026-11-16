#!/usr/bin/env python3
"""
mnemo_hist.py - mnemonic histogram of a code chunk, and the delta between two
builds.

A register-renumbering diff of a 12 KB function is unreadable: inserting one
instruction renames every register after it.  The multiset of mnemonics (and of
mnemonic+immediate pairs) is invariant under renaming, so it shows *what kind*
of instruction was added or removed without being drowned in register noise.

Usage:
  python tools/mnemo_hist.py --kernel kc_22H31.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --pair 0xfffffff007f3dcf8:0xfffffff007f05e04
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import vm_to_file  # noqa: E402
from kernel_functions import load_index  # noqa: E402

import capstone  # noqa: E402

HEX_RE = re.compile(r"#(0x[0-9a-f]+|\d+)")


def disasm(data: bytes, segs: List[dict], start: int, end: int) -> List[str]:
    off = vm_to_file(segs, start)
    if off is None:
        return []
    blob = data[off:off + (end - start)]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    return [f"{i.mnemonic} {i.op_str}" for i in md.disasm(blob, start)]


def hist(lines: List[str]) -> Counter:
    """Multiset of `mnemonic` plus, for value operations, the immediate.

    A branch target is an absolute address, so it is dropped: the same code
    lives at a different address in every build.  The immediate of a compare,
    a mask or a move is part of the check and is kept.
    """
    c = Counter()
    for line in lines:
        mnem = line.split()[0]
        if mnem.startswith("b") or mnem in ("cbz", "cbnz", "tbz", "tbnz",
                                            "adrp", "adr", "bl", "blr",
                                            "br", "ret", "nop"):
            c[mnem] += 1
            continue
        m = HEX_RE.search(line)
        c[mnem + (" " + m.group(1) if m else "")] += 1
    return c


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--pair", required=True, help="ADDR_A:ADDR_B")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    a, b = (int(x, 16) for x in args.pair.split(":"))
    spans = [(a, a), (b, b)]
    ends = [0, 0]

    hs = []
    for (path, label), (start, _), idx in zip(zip(args.kernel, labels), spans, (0, 1)):
        data = path.read_bytes()
        segs = parse_segments(data)
        idx_obj = load_index(path)
        span = idx_obj.span_of(start)
        st, en = span
        lines = disasm(data, segs, st, en)
        h = hist(lines)
        hs.append(h)
        print(f"[{label}] {st:#x}-{en:#x} ({en - st} bytes, {len(lines)} insns)")

    diff = hs[1] - hs[0]
    print("\n=== only in the second build (+n) ===")
    for k, v in sorted(diff.items()):
        if v > 0:
            print(f"  +{v:4d}  {k}")
    back = hs[0] - hs[1]
    print("\n=== only in the first build (-n) ===")
    for k, v in sorted(back.items()):
        if v > 0:
            print(f"  -{v:4d}  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
