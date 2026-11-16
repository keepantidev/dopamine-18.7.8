#!/usr/bin/env python3
"""
diff_classify.py - separate *offset churn* from *behaviour change*.

`kernel_tu_diff.py` compares functions after a relocation-tolerant
normalization: data addresses are dropped, branch targets inside the
function become relative, external ones become `@ext`.  That answers "which
functions did Apple touch", but not the mitigation question, because a struct
field that moved by eight bytes still shows up as a changed function.

This tool compares on three levels:

  rel     - relocation-tolerant, immediates kept.  Two functions that differ
            here differ in at least one constant or displacement.
  shape   - rel with *every* immediate masked (`[x19, #0x48]` -> `[x19]`,
            `add x8, x8, #0x10` -> `add x8, x8, #imm`, `cmp w0, #5` ->
            `cmp w0, #imm`).  Two functions that are equal here have the
            same instruction sequence - no new branch, no new call, no
            changed register use.  Only the constants moved.
  calls   - the sequence of callee identities of every `bl`.  A callee
            identity is the shape hash of the callee's first instructions,
            which survives the layout shift between two builds, so a call
            that was redirected to a different function is visible even
            though both render as `@ext`.

A changed function is classified as

  churn    - shape equal, rel different: only constants/displacements moved
  call     - shape and rel equal, call sequence different: the call graph
             changed
  behaviour- shape different: the instruction sequence itself changed

Usage:
  python tools/diff_classify.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_22H124.decompressed --label 18.7.2 \
      --anchor vm_map.c [--show]
"""

from __future__ import annotations

import argparse
import bisect
import difflib
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import parse_segments  # noqa: E402
from kernel_tu_diff import collect  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402

import capstone  # noqa: E402

MEMOP_RE = re.compile(r"\[(?:[a-z]\d+|sp)(?:, #(-?(?:0x[0-9a-f]+|\d+)))?\]")
BARE_IMM_RE = re.compile(r"(?<![\w#])#(-?(?:0x[0-9a-f]+|\d+))")
BRANCH_MNEMS = ("bl", "b", "cbz", "cbnz", "tbz", "tbnz")
REG_RE = re.compile(r"\b(x[0-9]+|w[0-9]+|v[0-9]+|b[0-9]+|h[0-9]+|s[0-9]+|d[0-9]+|q[0-9]+|sp|xzr|wzr|fp|lr)\b")
INTERNAL_OFF_RE = re.compile(r"@\+0x[0-9a-f]+")
LS_MNEMS = {"ldp", "stp", "ldr", "str", "ldrb", "strb", "ldrh", "strh",
            "ldrsw", "strsw", "ld1", "st1", "ld2", "st2", "ld3", "st3",
            "ld4", "st4", "ldp2", "stp2"}
DECISION_MNEMS = {"cmp", "cmn", "ccmp", "ccmn", "tst", "cbz", "cbnz", "tbz",
                  "tbnz", "csel", "cset", "csinc", "csinv", "csneg", "cinc",
                  "cinv", "ccsel", "ccset"}


def canonical_registers(ops: str, mapping: Dict[str, str]) -> str:
    """Renumber registers in order of first appearance.

    Two builds of the same source routinely differ only in the register
    allocator (`mov x21, x1` vs `mov x28, x1`).  Numbering the registers by
    first use removes that noise without hiding a changed instruction.
    """
    def repl(m: re.Match) -> str:
        tok = m.group(1)
        if tok in ("sp", "xzr", "wzr"):
            return tok
        num = "29" if tok == "fp" else ("30" if tok == "lr" else tok[1:])
        cls = "g" if tok[0] in ("x", "w") else "s"
        key = f"{cls}{num}"
        if key not in mapping:
            mapping[key] = str(len(mapping))
        return f"{tok[0]}c{mapping[key]}"
    return REG_RE.sub(repl, ops)


def mask_immediates(ops: str) -> str:
    """Mask every immediate: `[x19, #0x48]` -> `[x19]`, `add x8, x8, #0x10`
    -> `add x8, x8, #imm`, `cmp w0, #5` -> `cmp w0, #imm`."""
    out = MEMOP_RE.sub(lambda m: m.group(0) if m.group(1) is None else
                       "[%s]" % m.group(0)[1:].split(",")[0].strip(), ops)
    out = BARE_IMM_RE.sub("#imm", out)
    return out


def normalize(lines: List[str], start: int, end: int) -> List[str]:
    """Relocation-tolerant form of one function body."""
    out: List[str] = []
    pending = False
    for line in lines:
        body = line.split(": ", 1)[1] if ": " in line else line
        parts = body.split(" ", 1)
        mnem = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        if mnem in ("adrp", "adr"):
            out.append(f"{mnem} {ops.split(',')[0].strip()}")
            pending = True
            continue
        if pending:
            pending = False
            if mnem in ("add", "ldr", "str"):
                out.append(f"{mnem}@addr {ops.split(',')[0].strip()}")
                continue
        if mnem in BRANCH_MNEMS or mnem.startswith("b."):
            targets = re.findall(r"(0x[0-9a-f]+)", ops)
            if targets:
                addr = int(targets[-1], 16)
                if start <= addr < end:
                    out.append(f"{mnem} {ops.split('#')[0].strip()} @+{addr - start:#x}")
                else:
                    out.append(f"{mnem} {ops.split('#')[0].strip()} @ext")
                continue
        out.append(f"{mnem} {ops}".strip())
    return out


def canonical_form(rel: List[str]) -> List[str]:
    """Renumber the registers of a function body by first use."""
    mapping: Dict[str, str] = {}
    out = []
    for ln in rel:
        parts = ln.split(" ", 1)
        if len(parts) < 2:
            out.append(ln)
            continue
        out.append(f"{parts[0]} {canonical_registers(parts[1], mapping)}")
    return out


def shape_form(rel: List[str]) -> List[str]:
    """Structure of a function: opcodes, registers, no constants, no
    intra-function branch offsets, no data address computations.

    The `adrp`/`add` pair that materialises a global address is dropped: the
    compiler hoists and sinks those freely, and the *use* of the loaded value
    is what carries the behaviour.
    """
    out = []
    for ln in rel:
        parts = ln.split(" ", 1)
        if len(parts) < 2:
            out.append(parts[0])
            continue
        mnem = parts[0]
        if "@addr" in mnem:
            continue
        if mnem in ("adrp", "adr"):
            out.append(mnem)
            continue
        ops = mask_immediates(parts[1])
        ops = INTERNAL_OFF_RE.sub("@+off", ops)
        out.append((mnem + " " + ops).strip())
    return out


def immediates(rel: List[str]) -> List[str]:
    """All immediate constants of a function body, in order."""
    vals = []
    for ln in rel:
        parts = ln.split(" ", 1)
        if len(parts) < 2:
            continue
        for m in BARE_IMM_RE.finditer(parts[1]):
            vals.append(m.group(1))
    return vals


class Kernel:
    """One kernel build: function boundaries plus lazily computed hashes."""

    CALLEE_PROLOGUE = 32

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.segs = parse_segments(self.data)
        self.starts: List[int] = []
        self.start_seg: List[int] = []
        self.seg_end: List[int] = []
        self._shape_cache: Dict[int, str] = {}
        self._build_boundaries()

    def _build_boundaries(self) -> None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        segs = code_segments(self.segs)
        for si, s in enumerate(segs):
            chunk = self.data[s["fileoff"]:s["fileoff"] + s["filesize"]]
            if len(chunk) < s["filesize"]:
                continue
            base = s["vmaddr"]
            self.starts.append(base)
            self.start_seg.append(si)
            prev_ret = False
            for ins in md.disasm(chunk, base):
                if prev_ret and ins.mnemonic not in ("ret", "nop", "br", "b"):
                    self.starts.append(ins.address)
                    self.start_seg.append(si)
                prev_ret = ins.mnemonic == "ret"
        self.seg_end = [s["vmaddr"] + s["filesize"] for s in segs]
        order = sorted(range(len(self.starts)), key=lambda i: self.starts[i])
        self.starts = [self.starts[i] for i in order]
        self.start_seg = [self.start_seg[i] for i in order]

    def span_of(self, addr: int) -> Optional[Tuple[int, int]]:
        i = bisect.bisect_right(self.starts, addr) - 1
        if i < 0:
            return None
        st = self.starts[i]
        si = self.start_seg[i]
        if addr >= self.seg_end[si]:
            return None
        if i + 1 < len(self.starts) and self.start_seg[i + 1] == si:
            end = self.starts[i + 1]
        else:
            end = self.seg_end[si]
        return st, end

    def _disasm(self, start: int, count: Optional[int] = None) -> List[str]:
        off = vm_to_file(self.segs, start)
        if off is None:
            return []
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        md.skipdata = True
        blob = self.data[off:off + (count or 0) * 4] if count else \
            self.data[off:off + 0x400]
        return [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}"
                for ins in md.disasm(blob, start)]

    def callee_token(self, addr: int) -> str:
        """Identity of the function a `bl` points at.

        The identity is the shape hash of the callee's first instructions.
        The address of the callee moves between builds, the code at it does
        not, so the token survives a layout shift.
        """
        span = self.span_of(addr)
        if span is None:
            return "ext"
        st, _ = span
        cached = self._shape_cache.get(st)
        if cached is None:
            lines = self._disasm(st, self.CALLEE_PROLOGUE)
            body = "\n".join(shape_form(canonical_form(
                normalize(lines, st, st + 0x400))))
            cached = hashlib.sha256(body.encode()).hexdigest()[:12]
            self._shape_cache[st] = cached
        return cached


def analyse(kernel: Kernel, anchor: str, margin: int) -> Optional[dict]:
    c = collect(kernel.data, kernel.segs, anchor, margin)
    if c is None:
        return None
    for f in c["funcs"]:
        rel = canonical_form(normalize(f["lines"], f["start"], f["end"]))
        f["rel"] = rel
        f["shape"] = shape_form(rel)
        f["rel_text"] = "\n".join(rel)
        f["shape_text"] = "\n".join(f["shape"])
        f["imms"] = immediates(rel)
        f["decisions"] = decisions(rel)
        f["decision_pattern"] = [d.split(" ", 1)[0] for d in f["decisions"]]
        calls = []
        for line in f["lines"]:
            body = line.split(": ", 1)[1] if ": " in line else line
            mnem = body.split(" ", 1)[0]
            if mnem != "bl":
                continue
            targets = re.findall(r"(0x[0-9a-f]+)", body)
            if not targets:
                continue
            tgt = int(targets[-1], 16)
            if f["start"] <= tgt < f["end"]:
                calls.append(f"intra+{tgt - f['start']:#x}")
            else:
                calls.append(kernel.callee_token(tgt))
        f["calls"] = calls
    return c


def decisions(rel: List[str]) -> List[str]:
    """The decision sequence of a function: every comparison and every
    conditional branch, with the constants masked.

    A mitigation - a new check, a changed threshold, a new guard - shows up
    here.  Code generation differences (register allocation, copy-loop
    unrolling, address hoisting) do not.
    """
    out = []
    for ln in rel:
        parts = ln.split(" ", 1)
        mnem = parts[0]
        if mnem in DECISION_MNEMS or (mnem.startswith("b.") and mnem != "b.adr"):
            ops = parts[1] if len(parts) > 1 else ""
            out.append(f"{mnem} {mask_immediates(ops)}".strip())
    return out


def is_codegen_churn(fa: dict, fb: dict) -> bool:
    """True when the difference is confined to load/store pairs.

    The compiler re-schedules the vector copy loops between builds: the same
    bytes are copied, but with a different unroll (`ldp q0,q1` vs
    `ldr q0` + `str q0`) and a different order of the register pairs.  That
    is a code generation change, not a behaviour change.
    """
    changed = set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
            a=fa["shape"], b=fb["shape"], autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        for ln in fa["shape"][i1:i2] + fb["shape"][j1:j2]:
            changed.add(ln.split(" ", 1)[0])
    return bool(changed) and changed <= LS_MNEMS


def classify(a: List[dict], b: List[dict]) -> dict:
    """Align two function lists by their structural shape."""
    ha = [f["shape_text"] for f in a]
    hb = [f["shape_text"] for f in b]
    sm = difflib.SequenceMatcher(a=ha, b=hb, autojunk=False)
    churn: List[Tuple[dict, dict]] = []
    call_changed: List[Tuple[dict, dict]] = []
    codegen: List[Tuple[dict, dict]] = []
    behavioural: List[Tuple[Optional[dict], Optional[dict]]] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for ia, jb in zip(range(i1, i2), range(j1, j2)):
                fa, fb = a[ia], b[jb]
                if fa["rel_text"] != fb["rel_text"]:
                    churn.append((fa, fb))
                if fa["calls"] != fb["calls"]:
                    call_changed.append((fa, fb))
            continue
        if tag == "replace" and (i2 - i1) == (j2 - j1):
            for ia, jb in zip(range(i1, i2), range(j1, j2)):
                fa, fb = a[ia], b[jb]
                if fa["shape_text"] == fb["shape_text"]:
                    if fa["rel_text"] != fb["rel_text"]:
                        churn.append((fa, fb))
                    if fa["calls"] != fb["calls"]:
                        call_changed.append((fa, fb))
                elif is_codegen_churn(fa, fb):
                    codegen.append((fa, fb))
                else:
                    behavioural.append((fa, fb))
            continue
        for ia in range(i1, i2):
            behavioural.append((a[ia], None))
        for jb in range(j1, j2):
            behavioural.append((None, b[jb]))
    return {"churn": churn, "call_changed": call_changed, "codegen": codegen,
            "behavioural": behavioural}


def decision_census(c: dict) -> Counter:
    """Per-function *check pattern* of a translation unit.

    Only the mnemonics of the decisions are compared: which checks exist, in
    which order, how often.  The registers and the branch offsets around them
    are code generation noise, but a mitigation adds or removes a check and
    that shows up here.
    """
    return Counter(tuple(f["decision_pattern"]) for f in c["funcs"])


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", action="append", required=True)
    ap.add_argument("--margin", type=int, default=0x2000)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--max-diff", type=int, default=25)
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    kernels = []
    for path, label in zip(args.kernel, labels):
        print(f"[{label}] indexing {path.name} ...", flush=True)
        k = Kernel(path)
        print(f"[{label}] {len(k.starts)} function boundaries", flush=True)
        kernels.append(k)

    for anchor in args.anchor:
        sides = []
        for k, label in zip(kernels, labels):
            c = analyse(k, anchor, args.margin)
            if c is None:
                print(f"[{label}] anchor {anchor!r} has no code xref")
                return 1
            sides.append(c)
            print(f"[{label}] {anchor}: {len(c['funcs'])} functions", flush=True)

        a, b = sides[0], sides[1]
        da, db = decision_census(a), decision_census(b)
        same_decisions = da == db
        print(f"\n[{anchor}] DECISION census: {labels[0]}={sum(da.values())} "
              f"decisions in {len(da)} distinct functions, "
              f"{labels[1]}={sum(db.values())} in {len(db)}")
        print(f"[{anchor}] decision structure identical: "
              f"{'YES' if same_decisions else 'NO'}")
        if not same_decisions:
            for seq, n in (da - db).items():
                print(f"    -{labels[0]} only: {n}x {list(seq)}")
            for seq, n in (db - da).items():
                print(f"    +{labels[1]} only: {n}x {list(seq)}")
        res = classify(a["funcs"], b["funcs"])
        print(f"\n[{anchor}] functions with constant/displacement churn only: "
              f"{len(res['churn'])}")
        print(f"[{anchor}] functions whose call graph changed: "
              f"{len(res['call_changed'])}")
        print(f"[{anchor}] functions with code-generation churn only: "
              f"{len(res['codegen'])}")
        print(f"[{anchor}] functions changed BEHAVIOURALLY: "
              f"{len(res['behavioural'])}")
        for fa, fb in res["churn"][:args.max_diff]:
            da = fa["imms"]
            db = fb["imms"]
            moved = [f"{x}->{y}" for x, y in zip(da, db) if x != y][:6]
            print(f"    [churn] {labels[0]} {fa['start']:#x} -> {labels[1]} "
                  f"{fb['start']:#x}  ({fa['end'] - fa['start']}B)  "
                  f"{', '.join(moved)}")
        for fa, fb in res["call_changed"][:args.max_diff]:
            print(f"    [call]  {labels[0]} {fa['start']:#x} -> {labels[1]} "
                  f"{fb['start']:#x}  ({fa['end'] - fa['start']}B)")
        shown = 0
        for fa, fb in res["behavioural"]:
            if shown >= args.max_diff:
                print(f"... (stopping at --max-diff {args.max_diff})")
                break
            shown += 1
            if fa is None:
                print(f"\n+++ only in {labels[1]}: {fb['start']:#x} "
                      f"({fb['end'] - fb['start']}B)")
            elif fb is None:
                print(f"\n--- only in {labels[0]}: {fa['start']:#x} "
                      f"({fa['end'] - fa['start']}B)")
            else:
                print(f"\n=== behavioural change {labels[0]} {fa['start']:#x} "
                      f"({fa['end'] - fa['start']}B) -> {labels[1]} {fb['start']:#x} "
                      f"({fb['end'] - fb['start']}B)")
            if args.show and fa is not None and fb is not None:
                for line in difflib.unified_diff(fa["shape_text"].split("\n"),
                                                 fb["shape_text"].split("\n"),
                                                 fromfile=labels[0], tofile=labels[1],
                                                 lineterm="", n=2):
                    print("    " + line)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
