#!/usr/bin/env python3
"""
pmap_auth_sites.py - the authenticated reads of one signed field, per function.

`pac_auth_census.py` counts *every* authentication site in the kernel.
This tool answers a narrower question: for one field type - by default
`"_vm_map.pmap"`, the signed `pmap` pointer of `struct _vm_map` - where
exactly does the kernel authenticate it, and how many of those checks does
each build contain?

The answer is what pins a hardening to a release.  The check itself is
always the same shape (the compiler emits it for every read of a
`XNU_PTRAUTH_SIGNED_PTR` member):

    ldr   x16, [x19, #0x40]     ; map->pmap
    cbz   x16, ok               ; NULL: nothing to check
    add   x8, x19, #0x40        ; the field's own address
    mov   x17, x8
    movk  x17, #0x250c, lsl #48 ; discriminator of "_vm_map.pmap"
    autda x16, x17              ; authenticate it
    mov   x17, x16
    xpacd x17                   ; strip the PAC
    cmp   x16, x17
    b.eq  ok
    brk  #0xc472                ; BRK_AUTDA_FAILURE -> panic

so counting the sites inside one function is counting how many reads of
that field that function performs.  iOS 18.7.2 added two of them to the
page-fault path (in `vm_fault_validate_cs()`, which reads
`current_task()->map->pmap` and `current_thread()->map->pmap`); this tool
is what shows that.

Usage:
  python tools/pmap_auth_sites.py --kernel kc_1871.decompressed --label 18.7.1
  python tools/pmap_auth_sites.py --kernel a --label A --kernel b --label B --diff
  python tools/pmap_auth_sites.py --kernel a --anchor vm_fault.c
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments  # noqa: E402
from kernel_functions import load_index  # noqa: E402
from pac_field_census import split_ops, _imm  # noqa: E402
from ptrauth_discriminator import string_discriminator  # noqa: E402

import capstone  # noqa: E402

DEFAULT_FIELD = "_vm_map.pmap"


def _md() -> "capstone.Cs":
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    return md


def _defines(ins, reg: str) -> bool:
    ops = split_ops(ins.op_str)
    return bool(ops) and ops[0].strip().lower() == reg


def _field_of(insns: List[capstone.CsInsn], idx: int, reg: str
              ) -> Tuple[Optional[int], Optional[str]]:
    """The (offset, base) of the field whose address feeds the modifier.

    The modifier is built as `add x8, x19, #0x40` -> `mov x17, x8` ->
    `movk x17, #disc, lsl #48`, so walking the modifier register back to
    its `add` gives the offset of the field inside its struct.
    """
    for i in range(idx - 1, max(idx - 12, -1), -1):
        ins = insns[i]
        if not _defines(ins, reg):
            continue
        ops = split_ops(ins.op_str)
        if ins.mnemonic == "add" and len(ops) >= 3:
            imm = _imm(ops[2]) if ops[2].strip().startswith("#") else None
            if imm is not None:
                return imm, ops[1].strip().lower()
            return None, None
        if ins.mnemonic == "mov" and len(ops) >= 2:
            src = ops[1].strip().lower()
            if src.startswith("x") and src[1:].isdigit():
                return _field_of(insns, i, src)
            return None, None
        return None, None
    return None, None


def sites_in_insns(insns: List[capstone.CsInsn], disc: int) -> List[Dict]:
    """The authentication sites of `disc` inside one instruction list."""
    out: List[Dict] = []
    for i, ins in enumerate(insns):
        if ins.mnemonic != "movk":
            continue
        if "lsl #48" not in ins.op_str:
            continue
        ops = split_ops(ins.op_str)
        if len(ops) < 2 or not ops[1].strip().startswith("#"):
            continue
        if _imm(ops[1].strip()) != disc:
            continue
        mod_reg = ops[0].strip().lower()
        for j in range(i + 1, min(i + 8, len(insns))):
            if not insns[j].mnemonic.startswith("aut"):
                continue
            off, base = _field_of(insns, i, mod_reg)
            out.append({"addr": insns[j].address, "auth": insns[j].mnemonic,
                        "disc": disc, "offset": off, "base": base})
            break
    return out


def find_sites(data: bytes, segs: List[dict], disc: int) -> List[Dict]:
    """Every authentication site whose modifier carries `disc`."""
    md = _md()
    out: List[Dict] = []
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        out.extend(sites_in_insns(list(md.disasm(chunk, s["vmaddr"])), disc))
    return out


def scan(path: Path, disc: int) -> Dict:
    data = path.read_bytes()
    segs = parse_segments(data)
    sites = find_sites(data, segs, disc)
    index = load_index(path, use_cache=True)
    per_fn: Dict[Tuple[int, int], List[Dict]] = defaultdict(list)
    for s in sites:
        span = index.span_of(s["addr"]) or (0, 0)
        per_fn[span].append(s)
    return {"sites": sites, "per_fn": per_fn}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--field", default=DEFAULT_FIELD,
                    help="the signed-pointer type string (default: %(default)s)")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--min-sites", type=int, default=2,
                    help="only show functions with at least this many sites")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    disc = string_discriminator(args.field)
    print(f"field {args.field!r} -> discriminator 0x{disc:04x}\n")

    scans = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] scanning {path.name} ...", flush=True)
        sc = scan(path, disc)
        scans.append((label, sc))
        print(f"[{label}] {len(sc['sites'])} authenticated reads of "
              f"{args.field!r} in {len(sc['per_fn'])} functions\n")

    for label, sc in scans:
        print(f"=== {label}: functions with >= {args.min_sites} reads ===")
        rows = sorted(sc["per_fn"].items(),
                      key=lambda kv: (-len(kv[1]), kv[0][0]))
        for span, ss in rows:
            if len(ss) < args.min_sites:
                continue
            offs = sorted({s["offset"] for s in ss if s["offset"] is not None})
            offstr = ", ".join(hex(o) for o in offs) or "?"
            print(f"  fn {span[0]:#x}-{span[1]:#x}  reads={len(ss)}  "
                  f"offsets={offstr}")
            for s in sorted(ss, key=lambda x: x["addr"]):
                print(f"      {s['addr']:#x}  {s['auth']}  "
                      f"base={s['base']} off="
                      f"{hex(s['offset']) if s['offset'] is not None else '?'}")
        print()

    if args.diff and len(scans) >= 2:
        print("=== diff: reads per function, matched by rank ===")
        for i in range(len(scans) - 1):
            la, a = scans[i]
            lb, b = scans[i + 1]
            ra = sorted((v for v in a["per_fn"].values()
                         if len(v) >= args.min_sites), key=lambda v: -len(v))
            rb = sorted((v for v in b["per_fn"].values()
                         if len(v) >= args.min_sites), key=lambda v: -len(v))
            print(f"  {la} -> {lb}")
            for j in range(max(len(ra), len(rb))):
                na = len(ra[j]) if j < len(ra) else 0
                nb = len(rb[j]) if j < len(rb) else 0
                mark = "  <== changed" if na != nb else ""
                print(f"     rank {j}: {na} -> {nb}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
