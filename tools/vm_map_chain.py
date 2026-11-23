#!/usr/bin/env python3
"""Locate indexed VM callers and mask sites; folded hashes suggest matches, not equivalence."""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kernel_functions import FunctionIndex  # noqa: E402
from kernel_xref import code_segments  # noqa: E402
from verify_inpcb_offsets import parse_segments  # noqa: E402
from vm_map_gate import HEX_RE, MASK_MNEMONICS, load_scan, pair

import capstone

USER_FLAGS_MASK = 0xEFFFFFFF

# These entry addresses were measured on XS images, not XR variants.
VM_ENTRIES = {
    "18.7.8": {
        "vm_map_enter": 0xFFFFFFF007F4AFD0,
        "vm_map_enter_mem_object": 0xFFFFFFF007FCC580,
    },
    "18.7.1": {
        "vm_map_enter": 0xFFFFFFF007F469F0,
        "vm_map_enter_mem_object": 0xFFFFFFF007FC7FA8,
    },
}


def func_of(idx: FunctionIndex, addr: int) -> int:
    sp = idx.span_of(addr)
    return sp[0] if sp else addr


class Chain:
    def __init__(self, path: Path, label: str, levels: int, entries: Dict[str, int]):
        self.path = path
        self.label = label
        self.levels = levels
        self.entries = entries
        self.data = path.read_bytes()
        self.segs = parse_segments(self.data)
        self.idx = FunctionIndex(self.data, self.segs)
        self.callers: Dict[int, List[int]] = defaultdict(list)
        self.callees: Dict[int, Set[int]] = defaultdict(set)
        self.mask_sites: List[Tuple[int, str]] = []
        self._scan()
        self.order: List[int] = []
        self.level_of: Dict[int, int] = {}
        self._build_chain()

    def _scan(self) -> None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        for s in code_segments(self.segs):
            chunk = self.data[s["fileoff"]:s["fileoff"] + s["filesize"]]
            if len(chunk) < s["filesize"]:
                continue
            for ins in md.disasm(chunk, s["vmaddr"]):
                mn = ins.mnemonic
                if mn in ("bl", "b"):
                    try:
                        tgt = int(ins.op_str.lstrip("#"), 16)
                    except ValueError:
                        continue
                    if tgt & 3 == 0:
                        self.callers[tgt].append(ins.address)
                        self.callees[func_of(self.idx, ins.address)].add(tgt)
                if mn in MASK_MNEMONICS:
                    mask = HEX_RE.search(ins.op_str)
                    if mask and int(mask.group(1), 16) == USER_FLAGS_MASK:
                        self.mask_sites.append((ins.address, mn))

    def _build_chain(self) -> None:
        seen: Set[int] = set()
        frontier: List[int] = []
        for target in self.entries.values():
            for site in self.callers.get(target, []):
                f = func_of(self.idx, site)
                if f not in seen:
                    seen.add(f)
                    self.order.append(f)
                    self.level_of[f] = 0
                    frontier.append(f)
        level = 0
        while frontier and level < self.levels:
            level += 1
            nxt: List[int] = []
            for f in frontier:
                for site in self.callers.get(f, []):
                    g = func_of(self.idx, site)
                    if g not in seen:
                        seen.add(g)
                        self.order.append(g)
                        self.level_of[g] = level
                        nxt.append(g)
            frontier = nxt

    def mask_by_func(self) -> Dict[int, List[Tuple[int, str]]]:
        out: Dict[int, List[Tuple[int, str]]] = defaultdict(list)
        for a, mn in self.mask_sites:
            out[func_of(self.idx, a)].append((a, mn))
        return out

    def callee_funcs(self) -> List[int]:
        out: Set[int] = set()
        for f in self.order:
            for t in self.callees.get(f, set()):
                out.add(func_of(self.idx, t))
        return sorted(out)


def parse_entry_overrides(items: List[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError("entry override must be name=address: %r" % item)
        name, value = item.split("=", 1)
        out[name.strip()] = int(value.strip(), 0)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel-a", required=True, type=Path)
    ap.add_argument("--label-a", required=True)
    ap.add_argument("--kernel-b", required=True, type=Path)
    ap.add_argument("--label-b", required=True)
    ap.add_argument("--levels", type=int, default=8)
    ap.add_argument("--entry-a", action="append", default=[],
                    help="name=address of a chain entry in kernel A (repeatable)")
    ap.add_argument("--entry-b", action="append", default=[],
                    help="name=address of a chain entry in kernel B (repeatable)")
    args = ap.parse_args()
    if args.label_a == args.label_b:
        ap.error("comparison labels must be distinct")
    if args.levels < 0:
        ap.error("--levels must be nonnegative")

    entries_a = dict(VM_ENTRIES.get(args.label_a, {}))
    entries_a.update(parse_entry_overrides(args.entry_a))
    entries_b = dict(VM_ENTRIES.get(args.label_b, {}))
    entries_b.update(parse_entry_overrides(args.entry_b))
    if not entries_a or not entries_b:
        ap.error("unknown labels require explicit --entry-a/--entry-b name=address")

    SA = load_scan(args.kernel_a)
    SB = load_scan(args.kernel_b)
    print("XS entry addresses assumed unless overridden; normalized hashes fold external targets and ADRP operands")
    print("a normalized or mnemonic-only match is not proof of byte identity or behavior")
    chains = {}
    for label, path, entries in ((args.label_a, args.kernel_a, entries_a),
                                 (args.label_b, args.kernel_b, entries_b)):
        chains[label] = Chain(path, label, args.levels, entries)
        if any(not chains[label].callers.get(addr) for addr in entries.values()):
            raise SystemExit("entry has no direct callers in %s; verify image variant and override addresses" % label)
        print("=== %s: chain %d indexed spans, %d exact user-flags mask sites, entries %s" % (
            label, len(chains[label].order), len(chains[label].mask_sites),
            ", ".join("%s=%s" % (n, hex(a)) for n, a in entries.items())))

    A, B = chains[args.label_a], chains[args.label_b]
    maskA = A.mask_by_func()

    print()
    print("--- the flags gate")
    for f in A.callee_funcs():
        if f not in maskA:
            continue
        mb, how = pair(SA, SB, f)
        sa = SA.span_of(f)
        same = mb is not None and SA.hash_of_start.get(f) == SB.hash_of_start.get(mb[0])
        print("   func %s-%s (%d B)  mask test at %s" % (
            hex(sa[0]), hex(sa[1]), sa[1] - sa[0],
            ", ".join("%s %s" % (hex(a), mn) for a, mn in maskA[f])))
        print("        -> %s  %s" % (
            ("%s-%s (%d B)" % (hex(mb[0]), hex(mb[1]), mb[1] - mb[0])) if mb else "NO COUNTERPART",
            "NORMALIZED MATCH" if same else "UNVERIFIED CANDIDATE [%s]" % how))

    print()
    print("--- chain functions")
    for f in A.order:
        mb, how = pair(SA, SB, f)
        sa = SA.span_of(f)
        same = mb is not None and SA.hash_of_start.get(f) == SB.hash_of_start.get(mb[0])
        print("   lvl %d  %s-%s (%d B)  %s" % (
            A.level_of.get(f, -1), hex(sa[0]), hex(sa[1]), sa[1] - sa[0],
            "NORMALIZED MATCH" if same else ("UNVERIFIED CANDIDATE [%s]" % how if mb else "NO COUNTERPART")))

    changed = 0
    for f in A.callee_funcs():
        mb, how = pair(SA, SB, f)
        same = mb is not None and SA.hash_of_start.get(f) == SB.hash_of_start.get(mb[0])
        if same:
            continue
        changed += 1
        sa = SA.span_of(f)
        print("   nonmatching indexed callee  %s-%s (%d B) -> %s" % (
            hex(sa[0]), hex(sa[1]), sa[1] - sa[0],
            ("%s-%s (%d B) [%s]" % (hex(mb[0]), hex(mb[1]), mb[1] - mb[0], how)) if mb else "NO COUNTERPART"))
    print("indexed chain callees: %d, without normalized match: %d" % (len(A.callee_funcs()), changed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
