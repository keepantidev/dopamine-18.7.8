#!/usr/bin/env python3
"""
pac_trap_sim.py - emulate the kernel's PAC-integrity trap on real bytes.

iOS 18.7.8 reads signed kernel pointers through XNU's AUTDA_DIVERSIFIED
pattern (osfmk/arm64/machine_routines_asm.h).  For `vm_map->pmap` the code
looks like this in the 18.7.8 kernelcache:

    ldr   x8, [x27]              ; task->map   (a signed pointer)
    mov   x16, x8
    mov   x17, x27
    movk  x17, #0x5ef8, lsl #48 ; discriminator of "task.map"
    autda x16, x17               ; authenticate it
    ldr   x8, [x16, #0x40]!      ; map->pmap, and x16 = &map->pmap
    cbz   x8, ok                 ; NULL -> nothing to check
    mov   x9, x16
    mov   x16, x8
    mov   x17, x9
    movk  x17, #0x250c, lsl #48 ; discriminator of "_vm_map.pmap"
    autda x16, x17               ; authenticate it
    mov   x17, x16
    xpacd x17                    ; strip -> raw pointer
    cmp   x16, x17
    b.eq  ok
    brk   #0xc472                ; BRK_AUTDA_FAILURE -> kernel panic

This tool takes the *actual instruction words* out of a kernel image, decodes
them, and executes them in a small arm64 interpreter with a model of pointer
authentication.  The cryptographic part is modelled, not computed - the PAC
key is a per-boot secret that is not in a kernelcache - but the control flow,
the branch and the trap are the kernel's own code.

Scenarios:
  null      the guarded field is NULL            -> cbz skips the check
  valid     the field carries a PAC for this address+type -> no trap
  raw       a kernel write left a raw pointer (no PAC)     -> brk #0xc472
  moved     the field carries a PAC for a different address -> brk #0xc472
  parent    the parent pointer (task->map) was corrupted    -> poisoned
                                                        pointer deref

"raw", "moved" and "parent" are what an arbitrary kernel write leaves behind
in a `__ptrauth`-qualified field, and each of them is a kernel panic.

Usage:
  python tools/pac_trap_sim.py --kernel kc_1878_xs.decompressed --label 18.7.8
  python tools/pac_trap_sim.py --kernel ... --site 0xfffffff007f061ec
  python tools/pac_trap_sim.py --kernel ... --list
"""

from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_xref import vm_to_file  # noqa: E402
from pac_field_census import analyse_site, find_brk_sites, split_ops  # noqa: E402
from ptrauth_discriminator import build_table  # noqa: E402

import capstone  # noqa: E402

MASK64 = (1 << 64) - 1
TOP16 = 0xFFFF << 48
FAIL_TOP = 0x0000 << 48
FAIL_BIT = 1 << 55
RAW_BITS = 0x0000FFFFFFFFFFFF


class Trap(Exception):
    """The kernel takes a fatal trap."""

    def __init__(self, kind: str, detail: str = ""):
        super().__init__(kind)
        self.kind = kind
        self.detail = detail


class LeftBlock(Exception):
    """A branch left the check block - the kernel keeps running."""


def reg_num(name: str) -> int:
    name = name.strip().lower()
    if name in ("sp", "xzr", "wzr"):
        return 31
    return int(name.lstrip("x"), 10)


def parse_ops(op_str: str) -> List[str]:
    return split_ops(op_str)


class Field:
    """One 8-byte slot of a kernel object."""

    def __init__(self, addr: int, value: int, disc: Optional[int] = None):
        self.addr = addr
        self.value = value
        self.disc = disc
        self.pac_modifier: Optional[int] = None


class Machine:
    """A very small arm64 interpreter with a model of PAC state."""

    def __init__(self, insns: List[capstone.CsInsn], trace: bool = True):
        self.insns = insns
        self.trace = trace
        self.log: List[str] = []

        self.x: Dict[int, int] = {i: 0xFFFF8880_0100_0000 + i * 0x100
                                  for i in range(31)}
        self.prov: Dict[int, Optional[int]] = {i: None for i in range(31)}
        self.poisoned: Dict[int, bool] = {i: False for i in range(31)}
        self.nzcv = 0

        self.mem: Dict[int, Field] = {}
        self.cur_disc: Optional[int] = None
        self.next_obj = 0xFFFF8880_0400_0000
        self.discovery = True
        self.guarded: Optional[int] = None
        self.last_autda_field: Optional[int] = None

    # ---- memory model -------------------------------------------------
    def _fabricate(self, addr: int) -> Field:
        """An unknown slot reads as a signed pointer to a fresh object."""
        obj = self.next_obj
        self.next_obj += 0x1000
        value = obj | (0xABCD << 48)
        f = Field(addr, value)
        self.mem[addr] = f
        return f

    def _read(self, addr: int) -> Tuple[int, Optional[int]]:
        f = self.mem.get(addr)
        if f is None:
            f = self._fabricate(addr)
        return f.value, addr

    def _write(self, addr: int, value: int) -> None:
        f = self.mem.get(addr)
        if f is None:
            f = Field(addr, value)
            self.mem[addr] = f
        else:
            f.value = value

    # ---- execution ----------------------------------------------------
    def _t(self, text: str) -> None:
        if self.trace:
            self.log.append(text)

    def reset(self) -> None:
        self.x = {i: 0xFFFF8880_0100_0000 + i * 0x100 for i in range(31)}
        self.prov = {i: None for i in range(31)}
        self.poisoned = {i: False for i in range(31)}
        self.nzcv = 0
        self.cur_disc = None
        self.guarded = None
        self.last_autda_field = None

    def run(self) -> str:
        pc = 0
        try:
            while pc < len(self.insns):
                ins = self.insns[pc]
                pc += 1
                self._step(ins)
        except LeftBlock:
            return "continue"
        except Trap as t:
            if t.kind == "brk":
                self._t(f"  -> TRAP {t.detail} : kernel panic (brk #0xc472)")
            else:
                self._t(f"  -> TRAP {t.kind}: {t.detail} : kernel panic")
            return "trap"
        return "continue"

    def _step(self, ins: capstone.CsInsn) -> None:
        m = ins.mnemonic
        ops = parse_ops(ins.op_str)
        r = self

        if m == "nop":
            return

        if m in ("ldr", "ldur"):
            dst = reg_num(ops[0])
            mem = ops[1].strip().rstrip("!").strip("[]")
            base_s, _, off_s = mem.partition(",")
            base = reg_num(base_s)
            off = int(off_s.strip().lstrip("#"), 0) if off_s.strip() else 0
            if r.poisoned[base]:
                raise Trap("data abort",
                           f"dereference of the poisoned pointer "
                           f"{r.x[base]:#018x} (authentication had failed)")
            addr = (r.x[base] + off) & MASK64
            val, prov = r._read(addr)
            r.x[dst] = val
            r.prov[dst] = prov
            r.poisoned[dst] = False
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> x{dst} = {val:#018x}  (slot @{addr:#x})")
            if "!" in ins.op_str:
                r.x[base] = (addr) & MASK64
                r.prov[base] = addr
                r._t(f"  {'':16} writeback: x{base} = {addr:#018x}")
            return

        if m in ("str", "stur"):
            src = reg_num(ops[0])
            mem = ops[1].strip().rstrip("!").strip("[]")
            base_s, _, off_s = mem.partition(",")
            base = reg_num(base_s)
            off = int(off_s.strip().lstrip("#"), 0) if off_s.strip() else 0
            addr = (r.x[base] + off) & MASK64
            r._write(addr, r.x[src])
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> @{addr:#x} = {r.x[src]:#018x}")
            return

        if m in ("cbz", "cbnz"):
            src = reg_num(ops[0])
            val = r.x[src]
            take = (val == 0) if m == "cbz" else (val != 0)
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> x{src} = {val:#018x} : {'taken' if take else 'not taken'}")
            if take:
                raise LeftBlock()
            return

        if m == "add":
            dst = reg_num(ops[0])
            src = reg_num(ops[1])
            if len(ops) < 3 or not ops[2].strip().startswith("#"):
                raise NotImplementedError(
                    f"unsupported add form: {m} {ins.op_str}")
            imm = int(ops[2].lstrip("#"), 0)
            r.x[dst] = (r.x[src] + imm) & MASK64
            r.prov[dst] = r.prov[src]
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> x{dst} = {r.x[dst]:#018x}")
            return

        if m == "mov":
            dst = reg_num(ops[0])
            src = reg_num(ops[1])
            r.x[dst] = r.x[src]
            r.prov[dst] = r.prov[src]
            r.poisoned[dst] = r.poisoned[src]
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> x{dst} = {r.x[dst]:#018x}")
            return

        if m == "movk":
            dst = reg_num(ops[0])
            imm = int(ops[1].lstrip("#"), 0)
            shift = 0
            if len(ops) > 2 and "lsl" in ops[2]:
                shift = int(ops[2].split("#")[1], 0)
            r.x[dst] = (r.x[dst] & ~(0xFFFF << shift)) | (imm << shift)
            r.cur_disc = imm
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> x{dst} = {r.x[dst]:#018x}  (modifier {r.x[dst]:#018x})")
            return

        if m in ("autda", "autdb"):
            dst = reg_num(ops[0])
            modifier = r.x[reg_num(ops[1])]
            field = r.prov[dst]
            f = r.mem.get(field) if field is not None else None
            if f is None:
                r.x[dst] = (r.x[dst] & RAW_BITS) | TOP16
                r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                     f"-> x{dst} = {r.x[dst]:#018x}")
                return
            if r.discovery:
                f.disc = r.cur_disc
                f.pac_modifier = ((f.addr & ~TOP16) | ((r.cur_disc or 0) << 48)) & MASK64
                r.x[dst] = (f.value & RAW_BITS) | TOP16
                r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                     f"-> slot @{f.addr:#x} is '{f.disc:#06x}'; "
                     f"x{dst} = {r.x[dst]:#018x}")
                r.last_autda_field = f.addr
                return
            ok = (f.pac_modifier is not None and f.pac_modifier == modifier)
            raw = f.value & RAW_BITS
            if ok:
                r.x[dst] = raw | TOP16
                r.poisoned[dst] = False
                r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                     f"-> authenticated OK, x{dst} = {r.x[dst]:#018x}")
            else:
                r.x[dst] = raw | FAIL_TOP | FAIL_BIT
                r.poisoned[dst] = True
                r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                     f"-> AUTHENTICATION FAILED: slot @{f.addr:#x} holds no valid "
                     f"PAC for modifier {modifier:#018x}; x{dst} = {r.x[dst]:#018x} "
                     f"(poisoned)")
            r.last_autda_field = f.addr
            return

        if m in ("xpacd", "xpacb"):
            dst = reg_num(ops[0])
            r.x[dst] = (r.x[dst] & RAW_BITS) | TOP16
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> stripped x{dst} = {r.x[dst]:#018x}")
            return

        if m == "cmp":
            a = r.x[reg_num(ops[0])]
            b = r.x[reg_num(ops[1])]
            r.nzcv = 0
            if a == b:
                r.nzcv |= 0b0100
            elif a > b:
                r.nzcv |= 0b1000
            else:
                r.nzcv |= 0b0010
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> {a:#018x} vs {b:#018x} : "
                 f"{'EQUAL' if a == b else 'DIFFERENT'}")
            return

        if m.startswith("b."):
            cond = m[2:]
            Z = bool(r.nzcv & 0b0100)
            C = bool(r.nzcv & 0b1000)
            take = {"eq": Z, "ne": not Z, "cs": C, "cc": not C}.get(cond, False)
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} "
                 f"-> {'taken' if take else 'not taken'}")
            if take:
                raise LeftBlock()
            return

        if m == "brk":
            imm = int(ops[0].lstrip("#"), 0)
            r._t(f"  {ins.address:#x}: {m:<6} {ins.op_str:<26} -> executing the trap")
            if imm == 0xC472:
                r.guarded = r.last_autda_field
            raise Trap("brk", f"brk #{imm:#x}")

        raise NotImplementedError(f"unsupported instruction: {m} {ins.op_str}")


def load_sites(path: Path) -> Tuple[List[dict], Dict[int, str]]:
    data = path.read_bytes()
    segs = parse_segments(data)
    table = build_table()
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = False

    sites = []
    for addr in find_brk_sites(data, segs):
        off = vm_to_file(segs, addr)
        if off is None or off < 96:
            continue
        insns = list(md.disasm(data[off - 96:off + 4], addr - 96))
        disc, field_off, base = analyse_site(insns)
        names = table.get(disc or -1)
        sites.append({"addr": addr, "disc": disc, "off": field_off, "base": base,
                      "name": names[0] if names else None, "insns": insns})
    return sites, table


USE_ONLY = {
    "cbz", "cbnz", "tbz", "tbnz", "cmp", "cmn", "subs", "subsx",
    "str", "stur", "stp", "sturb", "strh", "sturbh",
    "b", "bl", "br", "blr", "ret", "brk", "svc", "hlt",
    "autda", "autdb", "autda", "xpacd", "xpacb", "xpaci", "xpaca",
    "nop", "dsb", "dmb", "isb",
}


def mem_base(ins: capstone.CsInsn) -> Optional[str]:
    """The base register of a load/store, if it has one."""
    ops = parse_ops(ins.op_str)
    if len(ops) < 2:
        return None
    mem = ops[1].strip().rstrip("!").strip("[]")
    base = mem.split(",")[0].strip()
    if base[:1] in ("x", "w") and base[1:].isdigit():
        return base
    return None


def defines(ins: capstone.CsInsn, reg: str) -> bool:
    """True if the instruction writes `reg` (a use does not define)."""
    if ins.mnemonic in USE_ONLY:
        return False
    ops = parse_ops(ins.op_str)
    if not ops:
        return False
    return ops[0].strip() == reg


def block_of(site: dict) -> List[capstone.CsInsn]:
    """The check block: from the load that feeds the first auth to the trap."""
    insns = site["insns"]
    ai = next((i for i, ins in enumerate(insns)
               if ins.mnemonic in ("autda", "autdb")), None)
    if ai is None:
        return insns
    reg = parse_ops(insns[ai].op_str)[0].strip()

    start = None
    for j in range(ai - 1, -1, -1):
        ins = insns[j]
        ops = parse_ops(ins.op_str)
        if not ops:
            continue
        if ins.mnemonic in ("mov", "movz", "movn") and len(ops) >= 2 and ops[0].strip() == reg:
            reg = ops[1].strip()
            continue
        if ins.mnemonic in ("ldr", "ldur", "ldp") and len(ops) >= 2 and ops[0].strip() == reg:
            start = j
            break
        if defines(ins, reg):
            break
    if start is None:
        return insns[ai:]

    # include the definition of the base register, so the chain is complete
    base = mem_base(insns[start])
    if base:
        k = start - 1
        while k >= 0:
            ins = insns[k]
            ops = parse_ops(ins.op_str)
            if not ops:
                k -= 1
                continue
            if ins.mnemonic in ("mov", "movz", "movn") and len(ops) >= 2 and ops[0].strip() == base:
                base = ops[1].strip()
                k -= 1
                continue
            if ins.mnemonic in ("ldr", "ldur", "ldp") and len(ops) >= 2 and ops[0].strip() == base:
                start = k
                break
            if defines(ins, base):
                break
            k -= 1
    return insns[start:]


def discover(site: dict) -> Machine:
    m = Machine(block_of(site), trace=False)
    m.discovery = True
    m.run()
    return m


def scenario_run(site: dict, base: Machine, scenario: str) -> Tuple[str, List[str], Machine]:
    m = Machine(block_of(site), trace=True)
    m.mem = copy.deepcopy(base.mem)
    m.next_obj = base.next_obj
    m.discovery = False

    guarded = base.last_autda_field
    fields = [f for f in m.mem.values() if f.disc is not None]
    parent = None
    if len(fields) >= 2:
        parent = fields[0].addr

    if scenario == "valid":
        pass
    elif scenario == "null" and guarded is not None:
        m.mem[guarded].value = 0
    elif scenario == "raw" and guarded is not None:
        f = m.mem[guarded]
        f.value = (f.value & RAW_BITS) | TOP16
        f.pac_modifier = None
    elif scenario == "moved" and guarded is not None:
        f = m.mem[guarded]
        f.pac_modifier = ((f.addr + 0x1000) & ~TOP16) | ((f.disc or 0) << 48)
    elif scenario == "parent" and parent is not None:
        f = m.mem[parent]
        f.value = (f.value & RAW_BITS) | TOP16
        f.pac_modifier = None
    else:
        raise SystemExit(f"scenario {scenario} does not apply to this site")

    verdict = m.run()
    return verdict, m.log, m


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", required=True, type=Path)
    ap.add_argument("--label", default=None)
    ap.add_argument("--field", default=None)
    ap.add_argument("--offset", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--site", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)

    sites, table = load_sites(args.kernel)
    label = args.label or args.kernel.name

    if args.list:
        print(f"{label}: {len(sites)} PAC sites")
        by_field: Dict[str, List[dict]] = {}
        for s in sites:
            by_field.setdefault(s["name"] or f"?0x{s['disc']:04x}", []).append(s)
        for name, group in sorted(by_field.items(), key=lambda kv: -len(kv[1])):
            offs = sorted({g["off"] for g in group if g["off"] is not None})
            print(f"  {name:<34} {len(group):>6} sites  offsets="
                  + ", ".join(f"0x{o:x}" for o in offs[:6]))
        return 0

    if args.site is not None:
        site = next((s for s in sites if s["addr"] == args.site), None)
        if site is None:
            raise SystemExit(f"no PAC site at {args.site:#x}")
    else:
        site = None
        for s in sites:
            if args.field and s["name"] != args.field:
                continue
            if args.offset is not None and s["off"] != args.offset:
                continue
            site = s
            break
        if site is None:
            raise SystemExit("no matching PAC site")

    name = site["name"] or f"?0x{site['disc']:04x}"
    print(f"=== {label}: PAC integrity check for '{name}' ===")
    print(f"    trap site     : {site['addr']:#x}")
    print(f"    discriminator : 0x{site['disc']:04x}")
    print(f"    kernel code:")
    for ins in block_of(site):
        print(f"      {ins.address:#x}: {ins.mnemonic:<6} {ins.op_str}")

    base = discover(site)
    print("\n    discovered pointer chain:")
    for addr, f in sorted(base.mem.items()):
        if f.disc is None:
            continue
        print(f"      slot @{addr:#x}  type discriminator 0x{f.disc:04x}"
              f"  value {f.value:#018x}  PAC modifier {f.pac_modifier:#018x}")

    results = {}
    for scenario in ("null", "valid", "raw", "moved", "parent"):
        try:
            verdict, log, _m = scenario_run(site, base, scenario)
        except SystemExit:
            continue
        results[scenario] = verdict
        print(f"\n--- scenario '{scenario}' ---")
        for line in log:
            print(line)
        print(f"    RESULT: "
              f"{'kernel panic' if verdict == 'trap' else 'execution continues'}")

    print("\n=== summary ===")
    for scenario, verdict in results.items():
        print(f"  {scenario:<8} -> {'PANIC' if verdict == 'trap' else 'continue'}")
    print("\nA kernel write that leaves a pointer without a valid PAC in a")
    print("__ptrauth-qualified field turns the next access of that field into")
    print("a kernel panic - either an explicit brk #0xc472 or a dereference of")
    print("the poisoned pointer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
