#!/usr/bin/env python3
"""
kernel_tu_sweep.py - "what did Apple actually touch" between two kernel builds.

`kernel_tu_diff.py` compares one translation unit at a time.  This tool does
the whole image at once:

  1. it harvests every `__FILE__`-style anchor string (`*.c`) from the image,
  2. it resolves the code cross-references to those strings with a *single*
     raw-word scan over the code segments (`adrp` + `add` of the same
     register) instead of one full disassembly per anchor,
  3. it derives each anchor's code span, splits it into functions and hashes
     every function with the relocation-tolerant normalizer,
  4. it prints, per translation unit, how many functions are byte-equal
     between the two builds and how many are new / gone.

The result is the list of XNU TUs that differ between the two builds - the
shortlist a mitigation hunt has to work through.

Usage:
  python tools/kernel_tu_sweep.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      [--json out.json] [--only-diff] [--margin 0x2000]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from array import array
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, file_to_vm, vm_to_file  # noqa: E402
from kernel_tu_diff import split_functions, disassemble, hash_function  # noqa: E402

import capstone  # noqa: E402

ANCHOR_RE = re.compile(rb"[A-Za-z0-9_][A-Za-z0-9_./-]{0,63}\.c\x00")


def harvest_anchors(data: bytes, segs: List[dict]) -> Dict[str, List[int]]:
    """name -> virtual addresses of every occurrence of that `*.c` string."""
    out: Dict[str, List[int]] = {}
    for m in ANCHOR_RE.finditer(data):
        name = m.group()[:-1].decode("ascii", "replace")
        vm = file_to_vm(segs, m.start())
        if vm is None:
            continue
        out.setdefault(name, []).append(vm)
    return out


def adrp_sites(data: bytes, segs: List[dict], pages: set) -> List[Tuple[int, int]]:
    """(site address, target page) of every `adrp` pointing into `pages`."""
    out: List[Tuple[int, int]] = []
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
            if w & 0x9F000000 != 0x90000000:
                continue
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            page = ((base + i * 4) & ~0xFFF) + (imm << 12)
            if page in pages:
                out.append((base + i * 4, page))
    return out


def resolve_refs(data: bytes, segs: List[dict], sites: List[Tuple[int, int]],
                 wanted: Dict[int, str]) -> Dict[str, List[int]]:
    """Map anchor name -> code addresses that materialise the anchor address."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    refs: Dict[str, List[int]] = {}
    for site, page in sites:
        off = vm_to_file(segs, site)
        if off is None:
            continue
        window = data[off:off + 16]
        adrp_reg = None
        for ins in md.disasm(window, site):
            if ins.mnemonic == "adrp":
                adrp_reg = ins.op_str.split(",")[0].strip()
                continue
            if adrp_reg is None:
                continue
            if ins.mnemonic != "add":
                continue
            ops = [o.strip() for o in ins.op_str.split(",")]
            if len(ops) != 3 or ops[1] != adrp_reg:
                continue
            imm = int(ops[2].lstrip("#"), 0)
            va = page + imm
            name = wanted.get(va)
            if name is not None:
                refs.setdefault(name, []).append(ins.address)
            break
    return refs


def cluster(refs: List[int], radius: int = 0x20000) -> List[int]:
    if not refs:
        return []
    refs = sorted(set(refs))
    best: List[int] = []
    for center in refs:
        group = [r for r in refs if abs(r - center) <= radius]
        if len(group) > len(best):
            best = group
    return best


def sweep(path: Path, margin: int) -> Dict[str, dict]:
    data = path.read_bytes()
    segs = parse_segments(data)
    anchors = harvest_anchors(data, segs)
    wanted: Dict[int, str] = {}
    pages = set()
    for name, vms in anchors.items():
        for vm in vms:
            wanted.setdefault(vm, name)
            pages.add(vm & ~0xFFF)
    sites = adrp_sites(data, segs, pages)
    refs = resolve_refs(data, segs, sites, wanted)

    result: Dict[str, dict] = {}
    for name, raw in refs.items():
        cl = cluster(raw)
        if not cl:
            continue
        lo, hi = min(cl) - margin, max(cl) + margin
        spans = split_functions(data, segs, lo, hi)
        hashes: List[str] = []
        for st, en in spans:
            lines = disassemble(data, segs, st, en)
            if not lines:
                continue
            hashes.append(hash_function(lines, st, en))
        result[name] = {"lo": lo, "hi": hi, "nfuncs": len(hashes),
                         "hashes": sorted(hashes), "refs": len(cl)}
    return result


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--only-diff", action="store_true",
                    help="print only TUs whose function sets differ")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    sweeps = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] sweeping {path.name} ...", flush=True)
        s = sweep(path, args.margin)
        sweeps.append(s)
        print(f"[{label}] {len(s)} translation units with code references", flush=True)

    a, b = sweeps[0], sweeps[1]
    common_names = sorted(set(a) & set(b))
    rows = []
    for name in common_names:
        ha, hb = set(a[name]["hashes"]), set(b[name]["hashes"])
        same = len(ha & hb)
        only_a = ha - hb
        only_b = hb - ha
        rows.append((name, len(ha), len(hb), same, len(only_a), len(only_b)))

    rows.sort(key=lambda r: (r[4] + r[5], -(r[1] + r[2])))
    print(f"\n{'TU':<44}{'A':>5}{'B':>5}{'same':>6}{'A-':>5}{'B-':>5}")
    shown = 0
    for name, na, nb, same, oa, ob in rows:
        if args.only_diff and oa == 0 and ob == 0:
            continue
        shown += 1
        print(f"{name:<44}{na:>5}{nb:>5}{same:>6}{oa:>5}{ob:>5}")
    print(f"\n{len(common_names)} TUs compared, {shown} shown")
    missing = sorted(set(a) ^ set(b))
    if missing:
        print(f"TUs present in only one build ({len(missing)}): "
              + ", ".join(missing[:40]))

    if args.json:
        payload = {"labels": labels,
                   "kernels": [str(p) for p in args.kernel],
                   "rows": [{"tu": r[0], "a": r[1], "b": r[2], "same": r[3],
                             "only_a": r[4], "only_b": r[5]} for r in rows],
                   "only_in_one": missing}
        args.json.write_text(json.dumps(payload, indent=1), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
