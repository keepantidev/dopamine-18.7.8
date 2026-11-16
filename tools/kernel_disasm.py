#!/usr/bin/env python3
"""
kernel_disasm.py - disassemble an arbitrary virtual-address range of a
decompressed Apple kernelcache.

The kernelcaches are stripped, so the only way to read a specific code path is
to name its virtual address. This tool maps VM -> file offset through the
Mach-O segment table and disassembles the requested window with capstone.

Usage:
  python tools/kernel_disasm.py --kernel kc_22H352.decompressed \
      --start 0xfffffff00839244c --end 0xfffffff00839254c
  python tools/kernel_disasm.py --kernel kc.decompressed --start 0x... \
      --end 0x... --grep 0x254
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402

import capstone  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--start", required=True, type=lambda s: int(s, 0))
    ap.add_argument("--end", required=True, type=lambda s: int(s, 0))
    ap.add_argument("--grep", default=None,
                    help="only print instructions whose text contains this")
    args = ap.parse_args(argv)

    data = args.kernel.read_bytes()
    segs = parse_segments(data)
    seg = next((s for s in segs
                if s["vmaddr"] <= args.start < s["vmaddr"] + s["filesize"]), None)
    if seg is None:
        print(f"error: {args.start:#x} is not in a file-backed segment")
        return 1
    off = seg["fileoff"] + (args.start - seg["vmaddr"])
    blob = data[off:off + (args.end - args.start)]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    for ins in md.disasm(blob, args.start):
        text = f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
        if args.grep and args.grep not in text:
            continue
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
