#!/usr/bin/env python3
"""
kernel_functions.py - a function index for a stripped Apple kernelcache.

The kernelcaches carry no symbol table, so a function has to be recovered
from the code itself.  The previous splitter (`kernel_tu_diff.split_functions`)
used only one signal - the instruction after a `ret` - and that produced
megaspans: one "function" of 19 KB in `ip_input.c`, 6.7 KB in
`uipc_socket.c`.  A span that big is not a function, it is a region, and a
diff over a region is unreadable.

Three signals together give real boundaries:

  bl target   every direct call target is the entry of a function.  This is
              the strongest signal: the kernel's own call graph names the
              entry points, even in stripped code.
  pacibsp     the arm64e prologue (`0xd503233f`) of every function with a
              frame.
  after ret   the instruction after a `ret` starts the next function; leaf
              functions have no `pacibsp` and are only visible this way.

A function span is `[start, next_start)`.  The index is built once per
kernel image and cached next to the image, so repeated experiments do not
re-disassemble 36 MB of `__TEXT_EXEC`.

Usage:
  python tools/kernel_functions.py --kernel kc_1878_xs.decompressed \
      --label 18.7.8 [--range 0xfffffff00822c000:0xfffffff00822d000]
"""

from __future__ import annotations

import argparse
import bisect
import os
import pickle
import re
import sys
from array import array
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402

import capstone  # noqa: E402

PACIBSP = 0xD503233F
HEX_RE = re.compile(r"#(0x[0-9a-f]+)")

CACHE_DIR = Path(os.environ.get("TEMP", "/tmp")) / "kernel_func_index"


class FunctionIndex:
    """Function starts of one kernel image, with the span of each."""

    def __init__(self, data: bytes, segs: List[dict]):
        self.data = data
        self.segs = segs
        self.starts = array("Q")
        self.seg_end = array("Q")
        self._build()

    # -- construction ---------------------------------------------------
    def _build(self) -> None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        hard: set = set()          # certain entries
        tail: set = set()          # entries after a tail call
        targets: set = set()       # every branch destination
        for s in code_segments(self.segs):
            chunk = self.data[s["fileoff"]:s["fileoff"] + s["filesize"]]
            if len(chunk) < s["filesize"]:
                continue
            base = s["vmaddr"]
            prev_ret = False
            prev_tail = False
            for ins in md.disasm(chunk, base):
                mnem = ins.mnemonic
                if mnem == "ret":
                    prev_ret = True
                    prev_tail = False
                    continue
                if prev_ret and mnem not in ("nop", "br", "b"):
                    hard.add(ins.address)
                # a tail call (`b` to another function) ends the function too
                if prev_tail and mnem != "nop":
                    tail.add(ins.address)
                prev_ret = False
                prev_tail = False
                if mnem == "bl":
                    m = HEX_RE.search(ins.op_str)
                    if m:
                        tgt = int(m.group(1), 16)
                        if tgt & 3 == 0:
                            hard.add(tgt)
                            targets.add(tgt)
                elif mnem in ("b", "br"):
                    m = HEX_RE.search(ins.op_str)
                    if m:
                        tgt = int(m.group(1), 16)
                        targets.add(tgt)
                        # a `b` to a far target is a tail call: the next
                        # instruction starts a new function
                        if abs(tgt - ins.address) > 0x40:
                            prev_tail = True
                elif mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
                    m = HEX_RE.search(ins.op_str)
                    if m:
                        targets.add(int(m.group(1), 16))
                elif mnem == "pacibsp":
                    hard.add(ins.address)
        # an entry that is the target of no branch is reached by fallthrough
        # only - that is the head of the next function
        starts = hard | {t for t in tail if t not in targets}
        # keep only starts that are inside an executable segment
        valid = set()
        for s in code_segments(self.segs):
            lo = s["vmaddr"]
            hi = s["vmaddr"] + s["filesize"]
            for st in starts:
                if lo <= st < hi:
                    valid.add(st)
        self.starts = array("Q", sorted(valid))
        self.seg_end = array("Q", [self._seg_end(st) for st in self.starts])

    def _seg_end(self, addr: int) -> int:
        for s in code_segments(self.segs):
            if s["vmaddr"] <= addr < s["vmaddr"] + s["filesize"]:
                return s["vmaddr"] + s["filesize"]
        return addr

    # -- queries --------------------------------------------------------
    def __len__(self) -> int:
        return len(self.starts)

    def span_of(self, addr: int) -> Optional[Tuple[int, int]]:
        """(start, end) of the function that contains `addr`."""
        i = bisect.bisect_right(self.starts, addr) - 1
        if i < 0:
            return None
        st = self.starts[i]
        if addr >= self.seg_end[i]:
            return None
        end = self.starts[i + 1] if i + 1 < len(self.starts) else self.seg_end[i]
        if end > self.seg_end[i]:
            end = self.seg_end[i]
        return st, end

    def functions_in(self, lo: int, hi: int) -> List[Tuple[int, int]]:
        """Function spans that overlap the vm range [lo, hi)."""
        out: List[Tuple[int, int]] = []
        n = len(self.starts)
        i = bisect.bisect_left(self.starts, lo)
        # a function may start before `lo` and reach into the range
        if i > 0:
            j = i - 1
            st = self.starts[j]
            end = self.starts[j + 1] if j + 1 < n else self.seg_end[j]
            if end > self.seg_end[j]:
                end = self.seg_end[j]
            if end > lo and (lo - st) < 0x8000:
                out.append((st, end))
        while i < n:
            st = self.starts[i]
            if st >= hi:
                break
            end = self.starts[i + 1] if i + 1 < n else self.seg_end[i]
            if end > self.seg_end[i]:
                end = self.seg_end[i]
            out.append((st, end))
            i += 1
        return out

    def disasm(self, start: int, end: int) -> List[str]:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        off = vm_to_file(self.segs, start)
        if off is None:
            return []
        blob = self.data[off:off + (end - start)]
        return [f"{i.address:#x}: {i.mnemonic} {i.op_str}"
                for i in md.disasm(blob, start)]


def _cache_path(path: Path) -> Path:
    st = path.stat()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{path.name}.{st.st_size}.{int(st.st_mtime)}.v2.idx"


def load_index(path: Path, use_cache: bool = True) -> FunctionIndex:
    cp = _cache_path(path)
    if use_cache and cp.exists():
        try:
            with cp.open("rb") as fh:
                blob = pickle.load(fh)
            return blob
        except Exception:
            pass
    data = path.read_bytes()
    segs = parse_segments(data)
    idx = FunctionIndex(data, segs)
    try:
        with cp.open("wb") as fh:
            pickle.dump(idx, fh, protocol=4)
    except Exception:
        pass
    return idx


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--label", default=None)
    ap.add_argument("--range", default=None,
                    help="vm range lo:hi to list")
    ap.add_argument("--address", default=None,
                    help="vm address to locate in the index")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args(argv)

    label = args.label or args.kernel.name
    print(f"[{label}] indexing {args.kernel.name} ...", flush=True)
    idx = load_index(args.kernel, use_cache=not args.no_cache)
    print(f"[{label}] {len(idx)} function starts", flush=True)

    if args.address:
        addr = int(args.address, 16)
        span = idx.span_of(addr)
        if span is None:
            print(f"  {addr:#x}: not inside a function")
        else:
            print(f"  {addr:#x} -> function {span[0]:#x}-{span[1]:#x} "
                  f"({span[1] - span[0]} bytes)")
    if args.range:
        lo, hi = (int(x, 16) for x in args.range.split(":"))
        for st, en in idx.functions_in(lo, hi):
            print(f"  {st:#x}-{en:#x} ({en - st} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
