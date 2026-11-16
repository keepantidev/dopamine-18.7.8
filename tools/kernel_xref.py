#!/usr/bin/env python3
"""
kernel_xref.py - locate a string anchor inside a decompressed Apple
kernelcache, follow its cross-references into code, dump the referencing
function, and diff that function between two kernel builds.

The kernelcaches are stripped (no LC_SYMTAB), so functions have to be found
by their data anchors.  XNU embeds type-name strings such as

    site.struct inpcb
    site.struct icmp6_filter

which are referenced by exactly the code paths that handle those structures.
Diffing the referencing function across builds tells us whether a given code
path changed between an iOS version that is known to work and the one we
target.

Usage:
  python tools/kernel_xref.py --kernel 22H31.decompressed --label 18.7.1 \
      --kernel 22H352.decompressed --label 18.7.8 \
      --anchor "site.struct icmp6_filter"
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from array import array
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_inpcb_offsets import KernelError, parse_segments  # noqa: E402

import capstone  # noqa: E402


def find_string_offsets(data: bytes, needle: str) -> List[int]:
    """Offsets of the *start* of every cstring containing needle.

    The code references the beginning of the string, so a substring match has
    to be walked back to the preceding NUL.
    """
    pat = needle.encode("latin1")
    out: List[int] = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i == -1:
            break
        s = i
        while s > 0 and data[s - 1] != 0:
            s -= 1
        if s not in out:
            out.append(s)
        start = i + 1
    return out


def file_to_vm(segs: List[dict], off: int) -> Optional[int]:
    for s in segs:
        if s["fileoff"] <= off < s["fileoff"] + s["filesize"]:
            return s["vmaddr"] + (off - s["fileoff"])
    return None


def vm_to_file(segs: List[dict], vm: int) -> Optional[int]:
    for s in segs:
        if s["vmaddr"] <= vm < s["vmaddr"] + s["filesize"]:
            return s["fileoff"] + (vm - s["vmaddr"])
    return None


def code_segments(segs: List[dict]) -> List[dict]:
    return [s for s in segs if s["name"] in ("__TEXT", "__PRELINK_TEXT", "__TEXT_EXEC")
            and s["filesize"] > 0]


def find_xrefs(data: bytes, segs: List[dict], target_vm: int) -> List[dict]:
    """Find ADRP+ADD/LDR pairs referencing target_vm."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    page = target_vm & ~0xFFF
    lo12 = target_vm & 0xFFF
    refs: List[dict] = []
    for s in code_segments(segs):
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        if len(chunk) < s["filesize"]:
            continue
        # quick prefilter: an ADRP to the target page
        base = s["vmaddr"]
        # array('I') keeps the words at 4 bytes each; struct.unpack would
        # materialise a tuple of Python ints and eat hundreds of MB
        words = array("I")
        words.frombytes(chunk[:len(chunk) - (len(chunk) % 4)])
        if sys.byteorder != "little":
            words.byteswap()
        page_hits = []
        for i, w in enumerate(words):
            if w & 0x9F000000 != 0x90000000:
                continue
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            pc_page = (base + i * 4) & ~0xFFF
            if pc_page + (imm << 12) == page:
                page_hits.append((i, w & 0x1F))
        if not page_hits:
            continue
        for i, rd in page_hits:
            lo = max(0, i - 1) * 4
            hi = min(len(chunk), (i + 10) * 4)
            window = chunk[lo:hi]
            for ins in md.disasm(window, base + lo):
                if ins.address >= base + i * 4 and ins.address <= base + (i + 9) * 4:
                    m = re.search(r"#(0x[0-9a-f]+)", ins.op_str)
                    if m and int(m.group(1), 16) == lo12:
                        refs.append({
                            "segment": s["name"],
                            "insn": f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}",
                            "vmaddr": ins.address,
                        })
    return refs


def function_bounds(data: bytes, segs: List[dict], vm: int) -> Optional[Tuple[int, int]]:
    """Brute-force a function boundary around vm: last prologue before it,
    first ret after it."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    off = vm_to_file(segs, vm)
    if off is None:
        return None
    seg = next(s for s in code_segments(segs)
               if s["fileoff"] <= off < s["fileoff"] + s["filesize"])
    chunk = data[seg["fileoff"]:seg["fileoff"] + seg["filesize"]]
    idx = off - seg["fileoff"]
    back = chunk[max(0, idx - 4096):idx]
    fwd = chunk[idx:min(len(chunk), idx + 8192)]
    start = None
    for ins in md.disasm(back, max(0, idx - 4096) + seg["vmaddr"]):
        if re.match(r"stp\s+x29,\s*x30,\s*\[sp", ins.op_str):
            start = ins.address
    end = None
    for ins in md.disasm(fwd, seg["vmaddr"] + idx):
        if ins.mnemonic == "ret":
            end = ins.address + 4
            break
    if start is None:
        start = vm & ~0xF
    if end is None:
        end = vm + 0x100
    return start, end


def dump_function(data: bytes, segs: List[dict], vm: int) -> Optional[dict]:
    bounds = function_bounds(data, segs, vm)
    if bounds is None:
        return None
    start, end = bounds
    off = vm_to_file(segs, start)
    if off is None:
        return None
    blob = data[off:off + (end - start)]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    lines = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md.disasm(blob, start)]
    return {"start": start, "end": end, "bytes": blob, "disasm": lines,
            "sha": __import__("hashlib").sha256(blob).hexdigest()}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--anchor", required=True, help="string to anchor on")
    ap.add_argument("--show-disasm", action="store_true")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    dumps: List[Tuple[str, dict]] = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        segs = parse_segments(data)
        hits = find_string_offsets(data, args.anchor)
        print(f"\n=== {label} ({path.name}) anchor {args.anchor!r}: {len(hits)} string(s)")
        for off in hits:
            vm = file_to_vm(segs, off)
            print(f"    string at file 0x{off:x} vm {vm:#x}" if vm else
                  f"    string at file 0x{off:x} (unmapped)")
            if vm is None:
                continue
            refs = find_xrefs(data, segs, vm)
            print(f"    xrefs: {len(refs)}")
            for ref in refs[:6]:
                print(f"      {ref['segment']} {ref['insn']}")
                fd = dump_function(data, segs, ref["vmaddr"])
                if fd:
                    dumps.append((label, fd))
                    print(f"        function {fd['start']:#x}-{fd['end']:#x} "
                          f"({fd['end'] - fd['start']} bytes) sha256={fd['sha'][:16]}")
                    if args.show_disasm:
                        for line in fd["disasm"]:
                            print(f"          {line}")
    if len(dumps) >= 2:
        print("\n=== function comparison ===")
        for i in range(len(dumps) - 1):
            la, fa = dumps[i]
            lb, fb = dumps[i + 1]
            same = fa["bytes"] == fb["bytes"]
            print(f"{la} vs {lb}: {fa['start']:#x}/{fb['start']:#x} "
                  f"size {fa['end'] - fa['start']}/{fb['end'] - fb['start']} "
                  f"identical={same}")
            if not same:
                n = min(len(fa["bytes"]), len(fb["bytes"]))
                diff = [i for i in range(n) if fa["bytes"][i] != fb["bytes"][i]]
                print(f"    differing bytes: {len(diff)} of {n} (first at +0x{diff[0]:x})"
                      if diff else "    only length differs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
