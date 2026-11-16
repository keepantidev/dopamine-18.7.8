#!/usr/bin/env python3
"""
pac_field_census.py - what does the kernel authenticate, and where.

XNU reads a `__ptrauth`-qualified struct member through the AUTDA_DIVERSIFIED
pattern (osfmk/arm64/machine_routines_asm.h):

    ldr   x16, [xN, #0x40]        ; the signed pointer stored in the field
    cbz   x16, skip               ; NULL -> nothing to authenticate
    add   xM, xN, #0x40           ; modifier = address of the field
    mov   x17, xM
    movk  x17, #SALT, lsl #48     ; + the type discriminator
    autda x16, x17                ; authenticate
    mov   x17, x16
    xpacd x17                     ; strip -> raw pointer
    cmp   x16, x17
    b.eq  ok
    brk   #0xc472                 ; BRK_AUTDA_FAILURE -> kernel panic

The discriminator is `ptrauth_string_discriminator("<type>")`, a pure function
of the field's type string (see ptrauth_discriminator.py).  So every one of
those sites names the kernel field it protects, and the `add` in front of the
`autda` gives the field's offset inside its struct.

That makes this a map of the kernel's pointer-integrity surface: the list of
struct fields that are signed, and therefore the fields whose corruption by a
kernel write primitive turns into a `brk #0xc472` panic on the next access.

Usage:
  python tools/pac_field_census.py --kernel kc_1878_xs.decompressed --label 18.7.8
  python tools/pac_field_census.py --kernel a.decompressed --label A \\
                                  --kernel b.decompressed --label B --diff
"""

from __future__ import annotations

import argparse
import json
import sys
from array import array
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402
from ptrauth_discriminator import build_table  # noqa: E402

import capstone  # noqa: E402

BRK_AUTDA_FAILURE = 0xC472
BRK_ENC = 0xD4200000 | (BRK_AUTDA_FAILURE << 5)


def brk_immediate_census(path: Path) -> Counter:
    """Every `brk #imm` in the kernel, by immediate.

    The immediate sits in bits 23:5 of the encoding, so the instruction is
    recognised by `(w & 0xFF00001F) == 0xD4000000` - bits 23:21 must be
    *kept* by the mask, because they belong to the immediate.
    """
    data = path.read_bytes()
    segs = parse_segments(data)
    counts: Counter = Counter()
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        words = array("I")
        words.frombytes(chunk[:len(chunk) - (len(chunk) % 4)])
        if sys.byteorder != "little":
            words.byteswap()
        for w in words:
            if (w & 0xFF00001F) == 0xD4000000:
                counts[(w >> 5) & 0xFFFF] += 1
    return counts


def find_brk_sites(data: bytes, segs: List[dict]) -> List[int]:
    """Virtual addresses of every `brk #0xc472` (AUTDA failure trap)."""
    hits: List[int] = []
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        words = array("I")
        words.frombytes(chunk[:len(chunk) - (len(chunk) % 4)])
        if sys.byteorder != "little":
            words.byteswap()
        base = s["vmaddr"]
        for i, w in enumerate(words):
            if w == BRK_ENC:
                hits.append(base + i * 4)
    return hits


def split_ops(op_str: str) -> List[str]:
    """Split an operand list on commas that are not inside brackets."""
    out: List[str] = []
    depth = 0
    cur = ""
    for ch in op_str:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _imm(op: str) -> Optional[int]:
    op = op.strip()
    if op.startswith("#"):
        try:
            return int(op[1:], 0)
        except ValueError:
            return None
    return None


def analyse_site(insns: List[capstone.CsInsn]) -> Tuple[Optional[int], Optional[int], Optional[str]]:
    """(discriminator, field offset, base register) of one AUTDA site."""
    disc: Optional[int] = None
    salt_reg: Optional[str] = None
    off: Optional[int] = None
    base: Optional[str] = None

    for ins in reversed(insns):
        if disc is None and ins.mnemonic == "movk" and "lsl #48" in ins.op_str:
            ops = split_ops(ins.op_str)
            if len(ops) >= 2:
                v = _imm(ops[1])
                if v is not None:
                    disc = v
                    salt_reg = ops[0].strip()
        elif disc is not None and off is None and ins.mnemonic == "add":
            ops = split_ops(ins.op_str)
            if len(ops) == 3 and _imm(ops[2]) is not None:
                off = _imm(ops[2])
        elif off is not None and base is None and ins.mnemonic == "ldr":
            ops = split_ops(ins.op_str)
            if len(ops) == 2:
                mem = ops[1].strip().rstrip("!").strip("[]")
                base_s, _, off_s = mem.partition(",")
                if "#" in off_s and _imm(off_s) == off:
                    base = base_s.strip()
    return disc, off, base


def scan_kernel(path: Path) -> Dict[int, Tuple[Optional[str], int, Counter]]:
    """discriminator -> (type name, total count, field offset histogram)."""
    data = path.read_bytes()
    segs = parse_segments(data)
    table = build_table()

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = False

    counts: Dict[int, int] = defaultdict(int)
    offsets: Dict[int, Counter] = defaultdict(Counter)

    for site in find_brk_sites(data, segs):
        off = vm_to_file(segs, site)
        if off is None or off < 64:
            continue
        insns = list(md.disasm(data[off - 64:off + 4], site - 64))
        disc, field_off, _base = analyse_site(insns)
        if disc is None:
            continue
        counts[disc] += 1
        offsets[disc][field_off] += 1

    out: Dict[int, Tuple[Optional[str], int, Counter]] = {}
    for disc, n in counts.items():
        names = table.get(disc)
        out[disc] = (names[0] if names else None, n, offsets[disc])
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--diff", action="store_true",
                    help="compare the counts of two kernels per protected field")
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--immediates", action="store_true",
                    help="census of every `brk #imm`, not just the AUTDA trap")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    if args.immediates:
        for path, label in zip(args.kernel, labels):
            counts = brk_immediate_census(path)
            print(f"[{label}] {sum(counts.values())} brk instructions")
            for imm, n in counts.most_common():
                print(f"  brk #{imm:#06x}  {n:>7}")
        return 0

    scans = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] scanning {path.name} ...", flush=True)
        s = scan_kernel(path)
        scans.append(s)
        total = sum(n for _, n, _ in s.values())
        print(f"[{label}] {total} signed-pointer accesses over {len(s)} field types")

    for label, s in zip(labels, scans):
        print(f"\n=== {label}: most accessed signed fields ===")
        print(f"{'field':<34}{'disc':>7}{'sites':>8}  offsets")
        for disc, (name, n, offs) in sorted(s.items(), key=lambda kv: -kv[1][1])[:args.top]:
            pretty = name or f"?0x{disc:04x}"
            ostr = ", ".join(f"0x{o:x}:{c}" for o, c in offs.most_common(3)
                             if o is not None) or "-"
            print(f"{pretty:<34}0x{disc:>5x}{n:>8}  {ostr}")

    if args.diff and len(scans) >= 2:
        a, b = scans[0], scans[1]
        keys = set(a) | set(b)
        rows = []
        for k in keys:
            na = a.get(k, (None, 0, Counter()))[1]
            nb = b.get(k, (None, 0, Counter()))[1]
            if na != nb:
                name = a.get(k, (None, 0, None))[0] or b.get(k, (None, 0, None))[0]
                rows.append((name or f"?0x{k:04x}", na, nb, nb - na))
        rows.sort(key=lambda r: -abs(r[3]))
        print(f"\n=== fields whose access count changed: {labels[0]} -> {labels[1]} ===")
        print(f"{'field':<34}{labels[0]:>8}{labels[1]:>8}{'delta':>8}")
        for name, na, nb, d in rows:
            print(f"{name:<34}{na:>8}{nb:>8}{d:>+8}")

    if args.json:
        payload = {"labels": labels,
                   "kernels": [str(p) for p in args.kernel],
                   "scans": [{"disc": f"0x{d:04x}", "name": n, "count": c,
                              "offsets": {f"0x{o:x}": v for o, v in offs.items()}}
                             for d, (n, c, offs) in scans[0].items()]}
        args.json.write_text(json.dumps(payload, indent=1), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
