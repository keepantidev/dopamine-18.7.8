#!/usr/bin/env python3
"""
kernel_tu_diff.py - translation-unit level diff of two Apple kernel builds.

The kernelcaches are stripped, so a TU is located through its `__FILE__`
string ("vm_map.c", "memory_object.c", ...) which XNU keeps next to the
assertion strings of that translation unit.  Code that references that
string is code of that TU.

For each kernel the tool

  1. finds the anchor string and its code cross-references,
  2. derives the code span of the TU from the cross-reference range,
  3. splits that span into functions (arm64e entries: `pacibsp`, plus the
     instruction following a `ret`),
  4. normalizes every function body (relocation-tolerant) and hashes it,

and then reports the set difference: which functions are byte-equal between
the two builds, which are new and which disappeared - the concrete "what did
Apple touch in this TU" answer.

Normalization drops the data-dependent part of an address computation
(`adrp`/`adr` plus the `add`/`ldr`/`str` that completes it) and rewrites
branch targets: inside the TU they become an offset relative to the function
start, outside they become `@ext`.

Usage:
  python tools/kernel_tu_diff.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      --anchor "vm_map.c"
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import re
import sys
from array import array
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, file_to_vm, find_string_offsets, vm_to_file  # noqa: E402

import capstone  # noqa: E402

PACIBSP = 0xD503233F


def split_functions(data: bytes, segs: List[dict], lo_vm: int, hi_vm: int) -> List[Tuple[int, int]]:
    """Function spans inside a vm range.

    An arm64e function starts with `pacibsp`; leaf functions have no frame and
    are found by starting right after a `ret`.
    """
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    starts: List[int] = []
    prev_ret = False
    for s in code_segments(segs):
        seg_lo = max(lo_vm, s["vmaddr"])
        seg_hi = min(hi_vm, s["vmaddr"] + s["filesize"])
        if seg_hi <= seg_lo:
            continue
        off = vm_to_file(segs, seg_lo)
        if off is None:
            continue
        chunk = data[off:off + (seg_hi - seg_lo)]
        for ins in md.disasm(chunk, seg_lo):
            if prev_ret and ins.mnemonic not in ("ret", "nop", "br", "b"):
                starts.append(ins.address)
            prev_ret = ins.mnemonic == "ret"
    starts = sorted(set(starts))
    spans: List[Tuple[int, int]] = []
    for i, st in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else hi_vm
        spans.append((st, end))
    return spans


def disassemble(data: bytes, segs: List[dict], start: int, end: int) -> List[str]:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    off = vm_to_file(segs, start)
    if off is None:
        return []
    blob = data[off:off + (end - start)]
    return [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}" for ins in md.disasm(blob, start)]


def normalize(lines: List[str], func_start: int, func_end: int) -> List[str]:
    """Relocation-tolerant form of one function body.

    A branch target is kept as an offset only when it stays *inside the same
    function*: intra-function layout survives a rebuild, while a call to a
    sibling function moves with the surrounding code and would otherwise
    change every hash.
    """
    out: List[str] = []
    pending_adrp = False
    for line in lines:
        body = line.split(": ", 1)[1] if ": " in line else line
        parts = body.split(" ", 1)
        mnem = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        if mnem in ("adrp", "adr"):
            out.append(f"{mnem} {ops.split(',')[0].strip()}")
            pending_adrp = True
            continue
        if pending_adrp:
            pending_adrp = False
            if mnem in ("add", "ldr", "str"):
                out.append(f"{mnem} {ops.split(',')[0].strip()}, #imm")
                continue
        if mnem in ("bl", "b") or mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
            targets = re.findall(r"(0x[0-9a-f]+)", ops)
            if targets:
                addr = int(targets[-1], 16)
                if func_start <= addr < func_end:
                    out.append(f"{mnem} {ops.split('#')[0].strip()} @+{addr - func_start:#x}")
                else:
                    out.append(f"{mnem} {ops.split('#')[0].strip()} @ext")
                continue
        out.append(f"{mnem} {ops}".strip())
    return out


def hash_function(lines: List[str], func_start: int, func_end: int) -> str:
    return hashlib.sha256("\n".join(normalize(lines, func_start, func_end)).encode()).hexdigest()


def find_strict_xrefs(data: bytes, segs: List[dict], target_vm: int) -> List[int]:
    """Addresses of `adrp xD, page` + `add xD, xD, #lo12` pairs materialising
    `target_vm`.

    The generic xref scanner also accepts any instruction carrying the same
    12-bit immediate, which produces thousands of false hits across a 36 MB
    __TEXT_EXEC.  Here the addend must be an `add` of the *same* register the
    adrp wrote, which is how every address materialisation looks.
    """
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    page = target_vm & ~0xFFF
    lo12 = target_vm & 0xFFF
    hits: List[int] = []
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
            pc_page = (base + i * 4) & ~0xFFF
            if pc_page + (imm << 12) != page:
                continue
            window = chunk[i * 4:i * 4 + 16]
            adrp_reg = None
            for ins in md.disasm(chunk[i * 4:i * 4 + 4], base + i * 4):
                adrp_reg = ins.op_str.split(",")[0].strip()
            for ins in md.disasm(window, base + i * 4):
                if ins.mnemonic != "add":
                    continue
                ops = [o.strip() for o in ins.op_str.split(",")]
                if len(ops) != 3 or ops[1] != adrp_reg:
                    continue
                if ops[2] == f"#0x{lo12:x}":
                    hits.append(ins.address)
                break
    return sorted(set(hits))


def cluster_refs(refs: List[int], radius: int = 0x20000) -> List[int]:
    """Keep the densest cluster of cross-references.

    A TU's code is contiguous, so the references to its `__FILE__` string
    cluster tightly; anything far outside that cluster is a false positive.
    """
    if not refs:
        return []
    refs = sorted(refs)
    best: List[int] = []
    for center in refs:
        group = [r for r in refs if abs(r - center) <= radius]
        if len(group) > len(best):
            best = group
    return best


def tu_functions(data: bytes, segs: List[dict], anchor: str, margin: int = 0x2000):
    """Code span of the TU that owns `anchor`, plus its function list."""
    hits = [off for off in find_string_offsets(data, anchor)]
    refs: List[int] = []
    for off in hits:
        vm = file_to_vm(segs, off)
        if vm is None:
            continue
        refs.extend(find_strict_xrefs(data, segs, vm))
    if not refs:
        return None
    refs = cluster_refs(refs)
    lo = min(refs) - margin
    hi = max(refs) + margin
    spans = split_functions(data, segs, lo, hi)
    return {"lo": lo, "hi": hi, "spans": spans, "refs": refs}


def collect(data: bytes, segs: List[dict], anchor: str, margin: int) -> Optional[dict]:
    tu = tu_functions(data, segs, anchor, margin)
    if tu is None:
        return None
    lo, hi = tu["lo"], tu["hi"]
    out = []
    for st, en in tu["spans"]:
        lines = disassemble(data, segs, st, en)
        if not lines:
            continue
        out.append({"start": st, "end": en, "lines": lines,
                    "hash": hash_function(lines, st, en)})
    return {"lo": lo, "hi": hi, "funcs": out}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    res = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        segs = parse_segments(data)
        c = collect(data, segs, args.anchor, args.margin)
        if c is None:
            print(f"{label}: anchor {args.anchor!r} has no code xref")
            res.append(None)
            continue
        res.append(c)
        print(f"{label}: TU span {c['lo']:#x}-{c['hi']:#x}, {len(c['funcs'])} functions")

    a, b = res[0], res[1]
    if not a or not b:
        return 1

    ha = {f["hash"]: f for f in a["funcs"]}
    hb = {f["hash"]: f for f in b["funcs"]}
    common = set(ha) & set(hb)
    only_a = set(ha) - set(hb)
    only_b = set(hb) - set(ha)
    print(f"\nidentical functions: {len(common)}")
    print(f"only in {labels[0]}: {len(only_a)}")
    print(f"only in {labels[1]}: {len(only_b)}")

    for tag, only, src in (("only in " + labels[0], only_a, a),
                           ("only in " + labels[1], only_b, b)):
        for h in sorted(only):
            f = src["funcs"][[x["hash"] for x in src["funcs"]].index(h)]
            print(f"  [{tag}] {f['start']:#x}-{f['end']:#x} ({f['end'] - f['start']}B) "
                  f"sha={h[:16]}")
            if args.show:
                for line in normalize(f["lines"], f["start"], f["end"]):
                    print("      " + line)

    if args.show and common:
        # functions that share a hash but may still differ in size
        for h in sorted(common):
            fa, fb = ha[h], hb[h]
            if (fa["end"] - fa["start"]) != (fb["end"] - fb["start"]):
                print(f"  [size differs] {fa['start']:#x} vs {fb['start']:#x}: "
                      f"{fa['end'] - fa['start']}B vs {fb['end'] - fb['start']}B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
