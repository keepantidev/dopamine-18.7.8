#!/usr/bin/env python3
"""
kext_func_diff.py - function-level diff of one kext between two kernelcaches.

`kext_diff.py` hashes a kext's whole body and `kext_layout_diff.py` reports
which segment moved.  Neither answers the question the port needs: *which
function* of the kext changed, and did it change behaviourally or only by an
address shift.

This tool takes the member's `__TEXT_EXEC` segment (in a prelinked kernelcache
the code lives in the shared `__PRELINK_TEXT` region, the member's own
`__TEXT` holds only the Mach-O header), splits it into functions, normalizes
each body relocation-tolerantly and hashes it.  Functions that keep their hash
are unchanged; the ones that do not are printed as an instruction diff.

Usage:
  python tools/kext_func_diff.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_22H124.decompressed --label 18.7.2 \
      --member IOSurface [--show] [--max-diff 20]
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kext_diff import parse_fileset  # noqa: E402

import capstone  # noqa: E402

PROLOGUE_RE = re.compile(r"stp\s+x29,\s*x30,\s*\[sp,\s*#-\d+\]!")


def child_segments_full(data: bytes, base: int) -> List[dict]:
    """Segments of the Mach-O at `base` with vmaddr included."""
    if base + 32 > len(data):
        return []
    magic = int.from_bytes(data[base:base + 4], "little")
    if magic != 0xFEEDFACF:
        return []
    ncmds = int.from_bytes(data[base + 16:base + 20], "little")
    off = base + 32
    out: List[dict] = []
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct_unpack_2(data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x19:
            name = data[off + 8:off + 24].rstrip(b"\x00").decode("latin1")
            vmaddr = int.from_bytes(data[off + 24:off + 32], "little")
            fileoff = int.from_bytes(data[off + 40:off + 48], "little")
            filesize = int.from_bytes(data[off + 48:off + 56], "little")
            out.append({"name": name, "vmaddr": vmaddr,
                        "fileoff": fileoff, "filesize": filesize})
        off += cmdsize
    return out


def struct_unpack_2(data: bytes, off: int) -> Tuple[int, int]:
    cmd = int.from_bytes(data[off:off + 4], "little")
    cmdsize = int.from_bytes(data[off + 4:off + 8], "little")
    return cmd, cmdsize


def member_segment(data: bytes, member: str, segname: str) -> Optional[dict]:
    for e in parse_fileset(data):
        if member not in e["name"]:
            continue
        for s in child_segments_full(data, e["fileoff"]):
            if s["name"] == segname:
                return s
    return None


def split_functions(blob: bytes, base_vm: int) -> List[Tuple[int, int]]:
    """Function spans inside one executable segment.

    arm64e entries start with `pacibsp`; framed functions start with
    `stp x29, x30, [sp, #-N]!`; leaf functions are found by starting right
    after a `ret`.
    """
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    starts: List[int] = []
    prev_ret = False
    for ins in md.disasm(blob, base_vm):
        if prev_ret and ins.mnemonic not in ("ret", "nop", "br", "b", "pacibsp"):
            starts.append(ins.address)
        elif ins.mnemonic == "pacibsp":
            starts.append(ins.address)
        elif PROLOGUE_RE.match(f"{ins.mnemonic} {ins.op_str}"):
            starts.append(ins.address)
        prev_ret = ins.mnemonic == "ret"
    starts = sorted(set(starts))
    if not starts:
        return []
    end_vm = base_vm + len(blob)
    spans: List[Tuple[int, int]] = []
    for i, st in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else end_vm
        spans.append((st, end))
    return spans


def disassemble(blob: bytes, base_vm: int, start: int, end: int) -> List[str]:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    off = start - base_vm
    return [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
            for ins in md.disasm(blob[off:off + (end - start)], start)]


def normalize(lines: List[str], func_start: int, func_end: int) -> List[str]:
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


def collect(data: bytes, member: str, segname: str = "__TEXT_EXEC") -> Optional[dict]:
    seg = member_segment(data, member, segname)
    if seg is None or seg["filesize"] == 0:
        return None
    off = seg["fileoff"]
    blob = data[off:off + seg["filesize"]]
    base = seg["vmaddr"]
    funcs = []
    for st, en in split_functions(blob, base):
        lines = disassemble(blob, base, st, en)
        if not lines:
            continue
        h = hashlib.sha256("\n".join(normalize(lines, st, en)).encode()).hexdigest()
        funcs.append({"start": st, "end": en, "lines": lines, "hash": h})
    return {"funcs": funcs, "seg": seg}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--member", required=True)
    ap.add_argument("--segment", default="__TEXT_EXEC")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--max-diff", type=int, default=20)
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    sides = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        c = collect(data, args.member, args.segment)
        if c is None:
            print(f"[{label}] member {args.member!r} has no {args.segment}")
            return 1
        sides.append(c)
        print(f"[{label}] {args.member} {args.segment} "
              f"{c['seg']['filesize']}B, {len(c['funcs'])} functions", flush=True)

    a, b = sides[0], sides[1]
    ha = [f["hash"] for f in a["funcs"]]
    hb = [f["hash"] for f in b["funcs"]]
    sm = difflib.SequenceMatcher(a=ha, b=hb, autojunk=False)

    same = sum(bl.size for bl in sm.get_matching_blocks())
    print(f"\nidentical functions: {same}/{min(len(ha), len(hb))}")

    shown = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        for ia, jb in zip(range(i1, i2), range(j1, j2)):
            fa, fb = a["funcs"][ia], b["funcs"][jb]
            shown += 1
            print(f"\n=== changed function {labels[0]} {fa['start']:#x} "
                  f"({fa['end'] - fa['start']}B) -> {labels[1]} {fb['start']:#x} "
                  f"({fb['end'] - fb['start']}B)")
            if args.show and shown <= args.max_diff:
                na = normalize(fa["lines"], fa["start"], fa["end"])
                nb = normalize(fb["lines"], fb["start"], fb["end"])
                for line in difflib.unified_diff(na, nb, fromfile=labels[0],
                                                 tofile=labels[1], lineterm="",
                                                 n=2):
                    print("    " + line)
        for ia in range(i1, i2)[min(i2 - i1, j2 - j1):]:
            fa = a["funcs"][ia]
            print(f"\n--- only in {labels[0]}: {fa['start']:#x} ({fa['end'] - fa['start']}B)")
        for jb in range(j1, j2)[min(i2 - i1, j2 - j1):]:
            fb = b["funcs"][jb]
            print(f"\n+++ only in {labels[1]}: {fb['start']:#x} ({fb['end'] - fb['start']}B)")
    print(f"\n{shown} changed functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
