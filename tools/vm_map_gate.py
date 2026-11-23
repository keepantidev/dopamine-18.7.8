#!/usr/bin/env python3
"""
vm_map_gate.py - close the last hole of the vm_map comparison.

E19 compared the map path from `vm_map_enter` downwards.  The gate that
validates the *user supplied* flags of `mach_vm_map` sits above that, in a
translation unit that carries no `__FILE__` anchor - so the TU census of E17
(which harvests `*.c` anchors) never reached it, and E19.6 lists it as an
open item.

This tool reaches it without any symbol table:

  1. it indexes the functions of a kernelcache (`kernel_functions.py`),
  2. it resolves every direct branch target in one pass over the code
     segments (the caller map),
  3. it hashes every function with the relocation tolerant normalizer
     (`kernel_tu_diff.normalize`),
  4. it takes the callers of a given function, pairs them with the same
     functions in a second build by body hash, and prints the instruction
     level diff of every pair.

Usage:
  python tools/vm_map_gate.py \
      --kernel-a kc_1878_xs.decompressed --label-a 18.7.8 \
      --kernel-b kc_1871.decompressed  --label-b 18.7.1 \
      --entry 0xfffffff007f4afd0 --levels 2
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import pickle
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments  # noqa: E402
from kernel_functions import load_index  # noqa: E402
from kernel_tu_diff import normalize  # noqa: E402

import capstone  # noqa: E402

CACHE_DIR = Path(os.environ.get("TEMP", "/tmp")) / "kernel_func_index"
HEX_RE = __import__("re").compile(r"#(0x[0-9a-f]+)")
MASK_MNEMONICS = ("and", "ands", "bic", "bics", "orn", "eon", "eor", "tst")


class Scan:
    """One pass over a kernel image: caller map + per function body hash."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.segs = parse_segments(self.data)
        self.idx = load_index(path)
        self.callers: Dict[int, Set[int]] = defaultdict(set)
        self.hash_of_start: Dict[int, str] = {}
        self.by_hash: Dict[str, Tuple[int, int]] = {}
        self.skel_of_start: Dict[int, str] = {}
        self.by_skel: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
        self.lines_of_start: Dict[int, List[str]] = {}
        # every multi-bit constant the code tests against: a new validation
        # mask (the kind a "flags gate" is built from) shows up here
        self.masks: Counter = Counter()
        self._scan()

    # -- the pass -------------------------------------------------------
    def _scan(self) -> None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        starts = list(self.idx.starts)
        n = len(starts)
        si = 0
        buf: List[str] = []
        cur_start: Optional[int] = None

        def close_func(end: int) -> None:
            nonlocal buf, cur_start
            if cur_start is None or not buf:
                buf = []
                cur_start = None
                return
            h = hashlib.sha256("\n".join(normalize(buf, cur_start, end)).encode()).hexdigest()
            self.hash_of_start[cur_start] = h
            self.by_hash.setdefault(h, (cur_start, end))
            self.lines_of_start[cur_start] = normalize(buf, cur_start, end)
            # skeleton: the mnemonic sequence only, so a function that merely
            # moved a struct field (or an assert line number) still matches
            skel = hashlib.sha256(
                "\n".join(l.split(": ", 1)[1].split(" ", 1)[0] for l in buf).encode()
            ).hexdigest()
            self.skel_of_start[cur_start] = skel
            self.by_skel[skel].append((cur_start, end))
            buf = []
            cur_start = None

        for s in code_segments(self.segs):
            chunk = self.data[s["fileoff"]:s["fileoff"] + s["filesize"]]
            if len(chunk) < s["filesize"]:
                continue
            for ins in md.disasm(chunk, s["vmaddr"]):
                while si + 1 < n and starts[si + 1] <= ins.address:
                    close_func(starts[si + 1])
                    si += 1
                if cur_start is None:
                    cur_start = starts[si]
                buf.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                if ins.mnemonic in MASK_MNEMONICS:
                    m = HEX_RE.search(ins.op_str)
                    if m:
                        v = int(m.group(1), 16)
                        if bin(v).count("1") >= 3:
                            self.masks[(ins.mnemonic, v)] += 1
                if ins.mnemonic in ("bl", "b"):
                    m = HEX_RE.search(ins.op_str)
                    if m:
                        self.callers[int(m.group(1), 16)].add(ins.address)
            close_func(s["vmaddr"] + s["filesize"])
        # flush the tail
        if cur_start is not None:
            close_func(starts[-1] if n else (cur_start + 4))

    # -- queries --------------------------------------------------------
    def span_of(self, addr: int) -> Optional[Tuple[int, int]]:
        return self.idx.span_of(addr)

    def func_of(self, addr: int) -> Optional[int]:
        span = self.idx.span_of(addr)
        return span[0] if span else None

    def callers_of_function(self, start: int, end: int) -> Set[int]:
        """Functions that branch into [start, end)."""
        out: Set[int] = set()
        for target, srcs in self.callers.items():
            if start <= target < end:
                for src in srcs:
                    f = self.func_of(src)
                    if f is not None:
                        out.add(f)
        return out

    def lines(self, start: int, end: int) -> List[str]:
        return self.idx.disasm(start, end)


def cache_path(path: Path) -> Path:
    st = path.stat()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{path.name}.{st.st_size}.{int(st.st_mtime)}.scan6.pkl"


def pair(A: "Scan", B: "Scan", f: int) -> Tuple[Optional[Tuple[int, int]], str]:
    """The counterpart of A's function `f` in B.

    Exact match on the normalized body first; if the body changed (a moved
    struct field, a shifted assert line) fall back to the mnemonic skeleton
    and pick the candidate with the closest size.
    """
    spa = A.span_of(f)
    if spa is None:
        return None, "none"
    ha = A.hash_of_start.get(f)
    if ha:
        mb = B.by_hash.get(ha)
        if mb is not None:
            return mb, "exact"
    sk = A.skel_of_start.get(f)
    cands = B.by_skel.get(sk or "", [])
    if not cands:
        return None, "none"
    size_a = spa[1] - spa[0]
    cands = sorted(cands, key=lambda c: (abs((c[1] - c[0]) - size_a), c[0]))
    return cands[0], "skeleton"


def load_scan(path: Path) -> Scan:
    cp = cache_path(path)
    if cp.exists():
        try:
            with cp.open("rb") as fh:
                blob = pickle.load(fh)
            blob.idx = load_index(path)
            return blob
        except Exception:
            pass
    sc = Scan(path)
    try:
        with cp.open("wb") as fh:
            pickle.dump(sc, fh, protocol=4)
    except Exception:
        pass
    return sc


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-a", required=True, type=Path)
    ap.add_argument("--label-a", default=None)
    ap.add_argument("--kernel-b", required=True, type=Path)
    ap.add_argument("--label-b", default=None)
    ap.add_argument("--entry", required=True, type=lambda s: int(s, 16),
                    help="vm address of the entry function in build A")
    ap.add_argument("--levels", type=int, default=1,
                    help="how many levels of callers to walk up")
    ap.add_argument("--show", action="store_true", help="print the diff of changed pairs")
    ap.add_argument("--mask-census", action="store_true",
                    help="compare every multi-bit mask the code tests against, between the two builds")
    args = ap.parse_args(argv)

    la = args.label_a or args.kernel_a.name
    lb = args.label_b or args.kernel_b.name

    print(f"[{la}] scanning {args.kernel_a.name} ...", flush=True)
    A = load_scan(args.kernel_a)
    print(f"[{lb}] scanning {args.kernel_b.name} ...", flush=True)
    B = load_scan(args.kernel_b)

    span_a = A.span_of(args.entry)
    if span_a is None:
        print(f"entry {args.entry:#x} is not inside a function")
        return 1
    hash_a = A.hash_of_start.get(span_a[0])
    match, how = pair(A, B, span_a[0])
    print(f"[{la}] entry function {span_a[0]:#x}-{span_a[1]:#x} ({span_a[1]-span_a[0]} B) hash={hash_a[:12]}")
    if match is None:
        print(f"[{lb}] no counterpart of the entry function")
        return 1
    print(f"[{lb}] counterpart {match[0]:#x}-{match[1]:#x} ({match[1]-match[0]} B)  [{how}]")

    if args.mask_census:
        set_a = set(A.masks)
        set_b = set(B.masks)
        only_a = set_a - set_b
        only_b = set_b - set_a
        print(f"\n== mask census: {len(set_a)} distinct masks in {la}, {len(set_b)} in {lb}")
        print(f"   masks only in {la}: {len(only_a)}")
        for (mn, v) in sorted(only_a):
            print(f"      {mn} #{v:#x}   (x{A.masks[(mn, v)]} in {la}, x{B.masks.get((mn, v), 0)} in {lb})")
        print(f"   masks only in {lb}: {len(only_b)}")
        for (mn, v) in sorted(only_b):
            print(f"      {mn} #{v:#x}   (x{B.masks[(mn, v)]} in {lb}, x{A.masks.get((mn, v), 0)} in {la})")
        return 0

    frontier_a = {span_a[0]}
    frontier_b = {match[0]}
    seen_a: Set[int] = set()
    seen_b: Set[int] = set()
    changed = 0
    identical = 0
    for level in range(1, args.levels + 1):
        callers_a: Set[int] = set()
        callers_b: Set[int] = set()
        for f in frontier_a:
            sp = A.span_of(f)
            if sp:
                callers_a |= A.callers_of_function(*sp)
        for f in frontier_b:
            sp = B.span_of(f)
            if sp:
                callers_b |= B.callers_of_function(*sp)
        callers_a -= seen_a
        callers_b -= seen_b
        seen_a |= callers_a
        seen_b |= callers_b
        print(f"\n== level {level}: {len(callers_a)} callers in {la}, {len(callers_b)} in {lb}")
        for f in sorted(callers_a):
            spa = A.span_of(f)
            mb, how = pair(A, B, f)
            if mb is None:
                print(f"  [{la}] {spa[0]:#x}-{spa[1]:#x} ({spa[1]-spa[0]:5d} B)  NO COUNTERPART")
                changed += 1
                continue
            ha = A.hash_of_start.get(f)
            same = (ha == B.hash_of_start.get(mb[0]))
            if same:
                identical += 1
                print(f"  [{la}] {spa[0]:#x}-{spa[1]:#x} ({spa[1]-spa[0]:5d} B) == [{lb}] {mb[0]:#x}-{mb[1]:#x} ({mb[1]-mb[0]:5d} B)  identical")
            else:
                changed += 1
                print(f"  [{la}] {spa[0]:#x}-{spa[1]:#x} ({spa[1]-spa[0]:5d} B) != [{lb}] {mb[0]:#x}-{mb[1]:#x} ({mb[1]-mb[0]:5d} B)  DIFFERS [{how}]")
                if args.show:
                    na = normalize(A.lines(*spa), spa[0], spa[1])
                    nb = normalize(B.lines(*mb), mb[0], mb[1])
                    for line in difflib.unified_diff(na, nb, "A", "B", n=2, lineterm=""):
                        print("     " + line)
        frontier_a = callers_a
        frontier_b = callers_b
    print(f"\nidentical: {identical}, changed: {changed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
