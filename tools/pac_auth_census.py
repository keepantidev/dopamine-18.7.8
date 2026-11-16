#!/usr/bin/env python3
"""
pac_auth_census.py - every pointer the kernel authenticates, and where it sits.

`pac_field_census.py` counts the `brk #0xc472` sites, i.e. the places where
XNU's AUTDA_DIVERSIFIED macro turns an authentication failure into a panic.
That is only a *subset* of the kernel's authentication surface: the same
macro's success path is used all over the tree, and the compiler emits plain
`autda`/`autdb` for `__ptrauth`-qualified struct members whether or not the
failure is fatal.

This tool therefore walks the whole kernel and, for every
`autda`/`autdb`/`autia`/`autib` instruction, reconstructs:

  * which register holds the pointer being authenticated,
  * where that pointer was loaded from  -> the *field offset* in its struct,
  * how the authentication modifier was built:
      - `movk xN, #disc, lsl #48`  -> a diversified modifier; `disc` is
        ptrauth_string_discriminator("<type>"), so the *type* is recoverable,
      - `mov  xN, #salt`           -> a constant modifier (16-bit salt),
      - `add  xN, xB, #off`        -> the address of the field itself.

The result is the kernel's complete map of signed struct fields.  A field
that shows up in it is a field whose corruption by a kernel write primitive
poisons the next access - either an explicit `brk` or a poisoned-pointer
data abort.

Usage:
  python tools/pac_auth_census.py --kernel kc_1878_xs.decompressed --label 18.7.8
  python tools/pac_auth_census.py --kernel ... --offset 0x148
  python tools/pac_auth_census.py --kernel a --label A --kernel b --label B --diff
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402
from ptrauth_discriminator import build_table  # noqa: E402
from pac_field_census import split_ops, _imm  # noqa: E402

import capstone  # noqa: E402

WINDOW = 96          # bytes of context in front of the auth instruction
AUTH = ("autda", "autdb", "autia", "autib")
SIGN = ("pacda", "pacdb", "pacia", "pacib", "paciza", "pacdza", "paciaz",
        "pacibz", "pacga")
RETURN = ("autibsp", "autiasp", "pacibsp", "paciasp")


def _md() -> "capstone.Cs":
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    return md


def find_auth_sites(data: bytes, segs: List[dict]) -> List[Tuple[int, str]]:
    """(address, mnemonic) of every pointer-authentication instruction."""
    md = _md()
    out: List[Tuple[int, str]] = []
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        for addr, _size, mn, _op in md.disasm_lite(chunk, s["vmaddr"]):
            if mn in AUTH:
                out.append((addr, mn))
    return out


def _reg(op: str) -> str:
    return op.strip().lower()


def _mem_operand(ins) -> Optional[Tuple[str, Optional[int]]]:
    """(base register, immediate offset) of a load, if it has one."""
    if ins.mnemonic not in ("ldr", "ldur", "ldp", "ldpsw", "ldrb", "ldrh",
                             "ldrsw", "ldrsb", "ldrsh", "ldurb", "ldurh"):
        return None
    ops = split_ops(ins.op_str)
    if len(ops) < 2:
        return None
    mem = ops[1].strip().rstrip("!").strip("[]")
    base_s, _, off_s = mem.partition(",")
    base = _reg(base_s)
    if not (base.startswith("x") and base[1:].isdigit()):
        return None
    off = _imm(off_s) if "#" in off_s else 0
    return base, off


def _defines(ins, reg: str) -> bool:
    """Does this instruction write `reg`?"""
    ops = split_ops(ins.op_str)
    if not ops:
        return False
    dst = _reg(ops[0])
    if dst != reg:
        return False
    # A load with a writeback also writes the base register, not the dest.
    return True


def _trace_field(insns: List[capstone.CsInsn], reg: str,
                 depth: int = 0) -> Tuple[Optional[int], Optional[str]]:
    """Follow `reg` back to the load it came from -> (field offset, base)."""
    if depth > 6:
        return None, None
    for idx in range(len(insns) - 1, -1, -1):
        ins = insns[idx]
        if not _defines(ins, reg):
            continue
        mem = _mem_operand(ins)
        if mem is not None:
            return mem[1], mem[0]
        ops = split_ops(ins.op_str)
        if ins.mnemonic in ("mov", "orr") and len(ops) >= 2:
            src = _reg(ops[1])
            if src.startswith("x") and src[1:].isdigit():
                return _trace_field(insns[:idx], src, depth + 1)
        if ins.mnemonic == "add" and len(ops) >= 3:
            imm = _imm(ops[2]) if ops[2].strip().startswith("#") else None
            if imm is not None:
                src = _reg(ops[1])
                if src.startswith("x") and src[1:].isdigit():
                    return _trace_field(insns[:idx], src, depth + 1)
        return None, None
    return None, None


def analyse_site(insns: List[capstone.CsInsn]) -> Dict:
    """Classify one authentication site."""
    auth = insns[-1]
    ops = split_ops(auth.op_str)
    data_reg = _reg(ops[0]) if ops else ""
    mod_reg = _reg(ops[1]) if len(ops) > 1 else ""

    out = {"kind": auth.mnemonic, "disc": None, "salt": None,
           "field_off": None, "base": None, "mod_kind": None}

    # the pointer being authenticated
    off, base = _trace_field(insns[:-1], data_reg)
    out["field_off"] = off
    out["base"] = base

    # how the modifier was built
    prior = insns[:-1]
    for idx in range(len(prior) - 1, -1, -1):
        ins = prior[idx]
        if not _defines(ins, mod_reg):
            continue
        mops = split_ops(ins.op_str)
        if ins.mnemonic == "movk" and len(mops) >= 2 and "lsl #48" in ins.op_str:
            v = _imm(mops[1])
            if v is not None:
                out["disc"] = v
                out["mod_kind"] = "diversified"
                # the modifier register was seeded from the field's address
                if idx > 0:
                    prev = prior[idx - 1]
                    pops = split_ops(prev.op_str)
                    if prev.mnemonic == "mov" and len(pops) >= 2:
                        src = _reg(pops[1])
                        if src.startswith("x") and src[1:].isdigit():
                            aoff, _abase = _trace_field(prior[:idx - 1], src)
                            if aoff is not None:
                                out["addr_off"] = aoff
        elif ins.mnemonic in ("mov", "movz") and len(mops) >= 2:
            v = _imm(mops[1])
            if v is not None:
                out["salt"] = v
                out["mod_kind"] = "constant"
            else:
                src = _reg(mops[1])
                if src.startswith("x") and src[1:].isdigit():
                    aoff, _ = _trace_field(prior[:idx], src)
                    if aoff is not None:
                        out["addr_off"] = aoff
                        out["mod_kind"] = "address"
        break
    return out


def scan_kernel(path: Path) -> Dict:
    data = path.read_bytes()
    segs = parse_segments(data)
    md = _md()
    table = build_table()

    per_disc: Dict[int, Counter] = defaultdict(Counter)
    per_salt: Dict[int, Counter] = defaultdict(Counter)
    per_off: Counter = Counter()
    kinds: Counter = Counter()
    mod_kinds: Counter = Counter()
    unresolved = 0
    total = 0

    for addr, _mn in find_auth_sites(data, segs):
        off = vm_to_file(segs, addr)
        if off is None or off < WINDOW:
            continue
        win = list(md.disasm(data[off - WINDOW:off + 4], addr - WINDOW))
        if not win or win[-1].address != addr:
            continue
        info = analyse_site(win)
        total += 1
        kinds[info["kind"]] += 1
        mod_kinds[info["mod_kind"] or "unknown"] += 1
        if info["field_off"] is None:
            unresolved += 1
        else:
            per_off[info["field_off"]] += 1
        if info["disc"] is not None:
            per_disc[info["disc"]][info["field_off"]] += 1
        elif info["salt"] is not None:
            per_salt[info["salt"]][info["field_off"]] += 1

    return {
        "total": total,
        "kinds": kinds,
        "mod_kinds": mod_kinds,
        "per_off": per_off,
        "per_disc": per_disc,
        "per_salt": per_salt,
        "unresolved": unresolved,
        "table": table,
    }


def _name(table: Dict[int, List[str]], disc: Optional[int]) -> Optional[str]:
    if disc is None:
        return None
    names = table.get(disc)
    return names[0] if names else None


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--offset", type=lambda s: int(s, 0), default=None,
                    help="show only fields at this offset")
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--top", type=int, default=40)
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    scans = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] scanning {path.name} ...", flush=True)
        s = scan_kernel(path)
        scans.append(s)
        print(f"[{label}] {s['total']} auth sites, "
              f"{len(s['per_off'])} distinct field offsets, "
              f"{s['unresolved']} unresolved")
        print(f"[{label}] kinds: {dict(s['kinds'])}")
        print(f"[{label}] modifier kinds: {dict(s['mod_kinds'])}")

    for label, s in zip(labels, scans):
        table = s["table"]
        print(f"\n=== {label}: signed fields (by type) ===")
        print(f"{'type':<34}{'disc':>7}{'sites':>8}  offsets")
        rows = []
        for disc, offs in s["per_disc"].items():
            name = _name(table, disc)
            rows.append((name or f"?0x{disc:04x}", disc, sum(offs.values()), offs))
        rows.sort(key=lambda r: -r[2])
        for name, disc, n, offs in rows[:args.top]:
            ostr = ", ".join(f"0x{o:x}:{c}" for o, c in offs.most_common(4)
                             if o is not None) or "-"
            print(f"{name:<34}0x{disc:>5x}{n:>8}  {ostr}")

        unknown = [(d, o) for d, o in
                   ((d, s["per_disc"][d]) for d in s["per_disc"])
                   if _name(table, d) is None]
        if unknown:
            tot = sum(sum(o.values()) for _, o in unknown)
            print(f"  ({len(unknown)} discriminator(s) not in the XNU table, "
                  f"{tot} sites - Apple-internal types)")

        if args.offset is not None:
            print(f"\n=== {label}: fields at offset {args.offset:#x} ===")
            for disc, offs in sorted(s["per_disc"].items(),
                                     key=lambda kv: -kv[1][args.offset]):
                if offs[args.offset] == 0:
                    continue
                name = _name(table, disc)
                print(f"  {name or '?0x%04x' % disc:<34}0x{disc:>5x}"
                      f"  {offs[args.offset]:>6} sites")
            for salt, offs in sorted(s["per_salt"].items(),
                                     key=lambda kv: -kv[1][args.offset]):
                if offs[args.offset] == 0:
                    continue
                print(f"  <constant salt {salt:#06x}>{'':<14}{'':>7}"
                      f"  {offs[args.offset]:>6} sites")
            print(f"  total sites authenticating offset {args.offset:#x}: "
                  f"{s['per_off'][args.offset]}")

    if args.diff and len(scans) >= 2:
        a, b = scans[0], scans[1]
        print(f"\n=== field offsets whose authentication count changed: "
              f"{labels[0]} -> {labels[1]} ===")
        keys = set(a["per_off"]) | set(b["per_off"])
        rows = [(o, a["per_off"][o], b["per_off"][o]) for o in keys
                if a["per_off"][o] != b["per_off"][o]]
        rows.sort(key=lambda r: -abs(r[2] - r[1]))
        print(f"{'offset':>10}{labels[0]:>8}{labels[1]:>8}{'delta':>8}")
        for o, na, nb in rows:
            print(f"{('#0x%x' % o):>10}{na:>8}{nb:>8}{nb - na:>+8}")

    if args.json:
        payload = {"labels": labels,
                   "kernels": [str(p) for p in args.kernel],
                   "scans": []}
        for s in scans:
            payload["scans"].append({
                "total": s["total"],
                "unresolved": s["unresolved"],
                "kinds": dict(s["kinds"]),
                "mod_kinds": dict(s["mod_kinds"]),
                "per_off": {f"0x{o:x}": c for o, c in s["per_off"].items()},
                "per_disc": {f"0x{d:04x}": {"name": _name(s["table"], d),
                                           "offsets": {("0x%x" % o) if o is not None
                                                       else "?": c
                                                       for o, c in o_.items()}}
                             for d, o_ in s["per_disc"].items()},
            })
        args.json.write_text(json.dumps(payload, indent=1), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
