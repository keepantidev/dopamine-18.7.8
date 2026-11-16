#!/usr/bin/env python3
"""
kernel_func_diff.py - function-level diff of two kernel builds around a
string anchor.

The kernelcaches are stripped, so functions are located through data anchors.
For every kernel this tool

  1. finds the anchor string and its code cross-references,
  2. takes a window of code around the referencing function,
  3. splits the window into functions (arm64 prologue `stp x29, x30, [sp, #-N]!`),
  4. hashes each function body,

and then reports which functions are byte-identical between the two builds,
which are new, and which disappeared - the concrete "what did Apple change"
map for the code path the jailbreak exploit depends on.

Usage:
  python tools/kernel_func_diff.py --kernel 22H31.decompressed --label 18.7.1 \
      --kernel 22H352.decompressed --label 18.7.8 \
      --anchor "inpcb_get_ports_used" --window 65536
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
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import (code_segments, find_string_offsets, file_to_vm,  # noqa: E402
                         find_xrefs, vm_to_file)

import capstone  # noqa: E402

PROLOGUE = re.compile(r"stp\s+x29,\s*x30,\s*\[sp,\s*#-\d+\]!")


def split_functions(data: bytes, segs: List[dict], lo_vm: int, hi_vm: int):
    """Return [(start_vm, end_vm, body_bytes, disasm_lines)] for a vm range."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    starts: List[int] = []
    for s in code_segments(segs):
        seg_lo = max(lo_vm, s["vmaddr"])
        seg_hi = min(hi_vm, s["vmaddr"] + s["filesize"])
        if seg_hi <= seg_lo:
            continue
        off = vm_to_file(segs, seg_lo)
        chunk = data[off:off + (seg_hi - seg_lo)]
        for ins in md.disasm(chunk, seg_lo):
            if (ins.mnemonic == "stp" and ins.op_str.startswith("x29, x30, [sp, #-")
                    and "!" in ins.op_str):
                starts.append(ins.address)
    starts = sorted(set(starts))
    funcs = []
    for i, st in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else hi_vm
        off = vm_to_file(segs, st)
        if off is None:
            continue
        body = data[off:off + (end - st)]
        lines = [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
                 for ins in md.disasm(body, st)]
        funcs.append((st, end, body, lines))
    return funcs


def normalize(lines: List[str], ordinal, func_start: int) -> List[str]:
    """Strip layout-dependent details so two builds can be compared.

    - the absolute address prefix is dropped,
    - ADRP and the ADD/LDR that completes it lose their page/lo12 immediate
      (data moves between builds),
    - conditional branches keep their target as an offset relative to the
      function start (stable while the function body is unchanged),
    - BL targets become the ordinal of the callee inside the window, so the
      call graph survives relocation but not a changed call target.

    Everything else - opcodes, registers, struct offsets, constants - stays,
    because those are exactly what the exploit depends on.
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
                head = ops.split(",")[0].strip()
                out.append(f"{mnem} {head}, #imm")
                continue
        if mnem in ("bl", "b"):
            targets = re.findall(r"(0x[0-9a-f]+)", ops)
            if targets:
                addr = int(targets[-1], 16)
                idx = ordinal(addr)
                if idx is None:
                    out.append(f"{mnem} @out")
                elif idx == ordinal(func_start):
                    out.append(f"{mnem} @+{addr - func_start:#x}")
                else:
                    out.append(f"{mnem} @{idx}")
                continue
        if mnem in ("cbz", "cbnz", "tbz", "tbnz") or mnem.startswith("b."):
            targets = re.findall(r"(0x[0-9a-f]+)", ops)
            if targets:
                addr = int(targets[-1], 16)
                out.append(f"{mnem} {ops.split('#')[0].strip()} @+{addr - func_start:#x}")
                continue
        out.append(f"{mnem} {ops}".strip())
    return out


def hash_function(lines: List[str], ordinal, func_start: int) -> str:
    return hashlib.sha256("\n".join(normalize(lines, ordinal, func_start)).encode()).hexdigest()
def anchor_functions(data: bytes, segs: List[dict], anchor: str) -> List[int]:
    out: List[int] = []
    for off in find_string_offsets(data, anchor):
        vm = file_to_vm(segs, off)
        if vm is None:
            continue
        for ref in find_xrefs(data, segs, vm):
            out.append(ref["vmaddr"])
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", required=True)
    ap.add_argument("--window", type=int, default=65536)
    ap.add_argument("--show", action="store_true", help="print disassembly of changed functions")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    per_kernel = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        segs = parse_segments(data)
        refs = anchor_functions(data, segs, args.anchor)
        if not refs:
            print(f"{label}: anchor {args.anchor!r} has no code xref")
            per_kernel.append(None)
            continue
        base = min(refs)
        lo = base - args.window
        hi = base + args.window
        funcs = split_functions(data, segs, lo, hi)

        def make_ordinal(funcs_local):
            spans = [(f[0], f[1], i) for i, f in enumerate(funcs_local)]

            def ordinal(addr: int):
                for s, e, i in spans:
                    if s <= addr < e:
                        return i
                return None

            return ordinal

        ordn = make_ordinal(funcs)
        hashes = {hash_function(f[3], ordn, f[0]): f for f in funcs}
        per_kernel.append({"label": label, "funcs": funcs, "hashes": hashes,
                           "base": base, "ordinal": ordn})
        print(f"{label}: anchor at {base:#x}, window {lo:#x}-{hi:#x}, {len(funcs)} functions")

    a, b = per_kernel[0], per_kernel[1]
    if not a or not b:
        return 0
    fa, fb = a["funcs"], b["funcs"]
    print(f"\n{len(fa)} vs {len(fb)} functions in window")
    same = 0
    for i in range(min(len(fa), len(fb))):
        x, y = fa[i], fb[i]
        hx = hash_function(x[3], a["ordinal"], x[0])
        hy = hash_function(y[3], b["ordinal"], y[0])
        if hx == hy and (x[1] - x[0]) == (y[1] - y[0]):
            same += 1
            continue
        print(f"\n[{i}] CHANGED  {a['label']} {x[0]:#x}-{x[1]:#x} ({x[1] - x[0]}B)  "
              f"vs  {b['label']} {y[0]:#x}-{y[1]:#x} ({y[1] - y[0]}B)")
        if args.show:
            nx = normalize(x[3], a["ordinal"], x[0])
            ny = normalize(y[3], b["ordinal"], y[0])
            for line in difflib.unified_diff(nx, ny, lineterm="", n=2,
                                             fromfile=f"{a['label']}", tofile=f"{b['label']}"):
                print("    " + line)
    print(f"\nidentical: {same}/{min(len(fa), len(fb))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
