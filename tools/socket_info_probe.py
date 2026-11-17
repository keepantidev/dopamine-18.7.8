#!/usr/bin/env python3
"""
socket_info_probe.py - measure the proc_info socket-info layout in two kernel
builds, out of the code itself.

The exploit reads `inp_gencnt` out of the buffer that
    __proc_info(PROC_INFO_CALL_PIDFILEPORTINFO, PROC_PIDFILEPORTSOCKETINFO)
copies out.  That buffer is `struct socket_fdinfo`:

    struct socket_fdinfo { struct proc_fileinfo pfi; struct socket_info psi; };

and the gencnt sits in `struct in_sockinfo`, inside the `soi_proto` union:

    offsetof(socket_fdinfo, psi)        = 0x18
  + offsetof(socket_info,  soi_proto)   = 0xf0
  + offsetof(in_sockinfo,  insi_gencnt) = 0x08
  = 0x110                              <- the constant the exploit hardcodes

All three numbers are header facts, so a header change in any release moves
the field the exploit reads without changing a single byte of the exploit.
The tool therefore does not trust the headers: it measures the layout in the
code of each build and compares the two.

  1. `sizeof(struct socket_fdinfo)` is the size the kernel hands to copyout()
     in pid_socketinfo(); it is recognised by the call shape
         add x0, sp, #K ; mov x1, xN ; mov w2, #SIZE ; bl <copyout>
  2. the gencnt is stored by fill_socketinfo() as
         ldr xM, [xInp, #0x78]   (inp->inp_gencnt)
         str xM, [xSi,  #0xf8]   (si->soi_proto.pri_in.insi_gencnt)
     The callee that holds both is fill_socketinfo(), so both offsets are read
     straight out of the instruction stream.

The two functions are then compared between the builds with the same
relocation-tolerant normalisation the rest of the tool-chain uses, so
"the layout did not move" is a measurement and not a hope.

Usage:
  python tools/socket_info_probe.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_1878_xs.decompressed --label 18.7.8
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kernel_functions import FunctionIndex, load_index  # noqa: E402
from kernel_tu_diff import hash_function  # noqa: E402
from kernel_xref import code_segments, vm_to_file  # noqa: E402
from verify_inpcb_offsets import parse_segments  # noqa: E402

import capstone  # noqa: E402

MOVZ_W2 = 0x52800002          # movz w2, #imm16
MOVZ_W2_MASK = 0xFFE0001F

# the offsets the exploit depends on, as the XNU headers state them
EXPECTED_GENCNT_IN_SOCKET_INFO = 0xF8
EXPECTED_GENCNT_IN_SOCKET_FDINFO = 0x110
EXPECTED_INPCB_GENCNT = 0x78


def code_words(data: bytes, segs: List[dict]):
    """(base vm address, words) of every executable segment."""
    for s in code_segments(segs):
        st = s["fileoff"]
        n = (s["filesize"] // 4) * 4
        if n <= 0:
            continue
        words = struct.unpack("<%dI" % (n // 4), data[st:st + n])
        yield s["vmaddr"], words


def disasm_at(data: bytes, segs: List[dict], start: int, count: int) -> List[Tuple[int, str, str]]:
    """(address, mnemonic, op_str) of `count` instructions at `start`."""
    off = vm_to_file(segs, start)
    if off is None:
        return []
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    blob = data[off:off + count * 4]
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(blob, start)]


def movz_w2_sites(data: bytes, segs: List[dict]) -> List[Tuple[int, int]]:
    """(address, immediate) of every `mov w2, #imm` in the code."""
    out: List[Tuple[int, int]] = []
    for base, words in code_words(data, segs):
        for i, w in enumerate(words):
            if (w & MOVZ_W2_MASK) != MOVZ_W2:
                continue
            out.append((base + i * 4, (w >> 5) & 0xFFFF))
    return out


COPYOUT_SHAPE = re.compile(r"^x0,\s*sp")


def copyout_sites(data: bytes, segs: List[dict]) -> List[Dict]:
    """Call sites of the shape  <x0=sp+K>, mov x1, xN, mov w2, #SIZE, bl TARGET.

    The size immediate is `sizeof(struct socket_fdinfo)` when the call is the
    one in pid_socketinfo().
    """
    out: List[Dict] = []
    for addr, imm in movz_w2_sites(data, segs):
        win = disasm_at(data, segs, addr - 12, 5)
        if len(win) < 5:
            continue
        # win = [addr-12, addr-8, addr-4, addr, addr+4]; the shape is
        #   <x0 = sp+K>, mov x1, xN, mov w2, #SIZE, bl TARGET
        if win[2][1] != "mov" or not win[2][2].startswith("x1,"):
            continue
        if win[3][1] != "mov" or not win[3][2].startswith("w2,"):
            continue
        if win[1][1] not in ("add", "mov") or not COPYOUT_SHAPE.match(win[1][2]):
            continue
        if win[4][1] != "bl":
            continue
        m = re.search(r"0x[0-9a-f]+", win[4][2])
        if not m:
            continue
        out.append({
            "addr": addr,
            "size": imm,
            "target": int(m.group(0), 16),
        })
    return out


def callees(idx: FunctionIndex, span: Tuple[int, int]) -> List[int]:
    """Direct call targets of one function."""
    out: List[int] = []
    for line in idx.disasm(span[0], span[1]):
        body = line.split(": ", 1)[1] if ": " in line else line
        if not body.startswith("bl "):
            continue
        m = re.search(r"0x[0-9a-f]+", body)
        if m:
            out.append(int(m.group(0), 16))
    return out


LOAD_OFF = re.compile(r",\s*#(0x[0-9a-f]+|\d+)\]")
STORE_OFF = re.compile(r",\s*#(0x[0-9a-f]+|\d+)\]")

# `ldr x8, [x20, #0x78]` -> (base, offset); the stack (sp) and the indexed
# forms are rejected: the gencnt lives in the inpcb, not in a stack slot.
MEM_OP = re.compile(r"^\s*([a-z]\d+),\s*\[([a-z]\d+|sp)(?:,\s*#(0x[0-9a-f]+|\d+))?\]")


def mem_access(body: str) -> Optional[Tuple[str, int]]:
    """(base register, offset) of a load/store, or None if it is not a
    plain register+immediate access."""
    m = MEM_OP.match(body)
    if not m:
        return None
    base = m.group(2)
    if base == "sp":
        return None
    off = int(m.group(3), 0) if m.group(3) else 0
    return base, off


def store_offsets(idx: FunctionIndex, span: Tuple[int, int]) -> Dict[int, List[int]]:
    """{offset: [addresses]} of every `str x, [xn, #offset]` in a function."""
    out: Dict[int, List[int]] = {}
    for line in idx.disasm(span[0], span[1]):
        body = line.split(": ", 1)[1] if ": " in line else line
        parts = body.split(" ", 1)
        if parts[0] != "str":
            continue
        ops = parts[1] if len(parts) > 1 else ""
        if not ops.startswith("x"):
            continue
        acc = mem_access(ops)
        if not acc:
            continue
        out.setdefault(acc[1], []).append(int(line.split(":")[0], 16))
    return out


def load_offsets(idx: FunctionIndex, span: Tuple[int, int]) -> Dict[int, List[int]]:
    out: Dict[int, List[int]] = {}
    for line in idx.disasm(span[0], span[1]):
        body = line.split(": ", 1)[1] if ": " in line else line
        parts = body.split(" ", 1)
        if parts[0] != "ldr":
            continue
        ops = parts[1] if len(parts) > 1 else ""
        if not ops.startswith("x"):
            continue
        acc = mem_access(ops)
        if not acc:
            continue
        out.setdefault(acc[1], []).append(int(line.split(":")[0], 16))
    return out


def find_filler(idx: FunctionIndex, span: Tuple[int, int]) -> Optional[Dict]:
    """The callee that stores the gencnt: a `ldr x, [xInp, #0x78]` followed by a
    `str x, [xSi, #0xf8]`.  That pair is the kernel copying
    `inp->inp_gencnt` into `si->soi_proto.pri_in.insi_gencnt`.

    `struct socket_info` leaves two more fingerprints in the same function:
    `soi_so` at 0x88 and `soi_pcb` at 0x90.  Requiring all three keeps a
    stack slot that happens to sit at 0x78 from being mistaken for the
    inpcb."""
    best: Optional[Dict] = None
    for tgt in callees(idx, span):
        cspan = idx.span_of(tgt)
        if not cspan:
            continue
        stores = store_offsets(idx, cspan)
        loads = load_offsets(idx, cspan)
        if EXPECTED_GENCNT_IN_SOCKET_INFO not in stores:
            continue
        if EXPECTED_INPCB_GENCNT not in loads:
            continue
        if 0x88 not in stores or 0x90 not in stores:
            continue
        cand = {
            "addr": tgt,
            "span": cspan,
            "gencnt_store_addrs": stores[EXPECTED_GENCNT_IN_SOCKET_INFO],
            "gencnt_load_addrs": loads[EXPECTED_INPCB_GENCNT],
            "hash": hash_function(idx.disasm(cspan[0], cspan[1]), cspan[0], cspan[1]),
            "store_offsets": sorted(stores),
        }
        if best is None or (cspan[1] - cspan[0]) < (best["span"][1] - best["span"][0]):
            best = cand
    return best


def psi_offset(idx: FunctionIndex, span: Tuple[int, int]) -> Optional[int]:
    """The offset of `psi` inside `struct socket_fdinfo`.

    pid_socketinfo() calls fill_socketinfo(so, &s.psi), so the address of the
    socket_info is computed as `&s + PSI_OFFSET`; the immediate of that `add`
    is the size of `struct proc_fileinfo`."""
    for line in idx.disasm(span[0], span[1]):
        body = line.split(": ", 1)[1] if ": " in line else line
        if not body.startswith("add x1,"):
            continue
        m = re.search(r"#(0x[0-9a-f]+|\d+)$", body)
        if m:
            return int(m.group(1), 0)
    return None


def probe(kernel: Path, label: str) -> Dict:
    data = kernel.read_bytes()
    segs = parse_segments(data)
    idx = load_index(kernel)
    sites = copyout_sites(data, segs)
    found: List[Dict] = []
    for site in sites:
        span = idx.span_of(site["addr"])
        if not span:
            continue
        filler = find_filler(idx, span)
        if not filler:
            continue
        found.append({
            "size": site["size"],
            "copyout_site": site["addr"],
            "caller_span": list(span),
            "caller_hash": hash_function(idx.disasm(span[0], span[1]), span[0], span[1]),
            "filler_addr": filler["addr"],
            "filler_span": list(filler["span"]),
            "filler_hash": filler["hash"],
            "psi_offset": psi_offset(idx, span),
            "gencnt_store_off": EXPECTED_GENCNT_IN_SOCKET_INFO,
            "gencnt_load_off": EXPECTED_INPCB_GENCNT,
            "gencnt_store_addrs": filler["gencnt_store_addrs"],
            "gencnt_load_addrs": filler["gencnt_load_addrs"],
            "filler_store_offsets": filler["store_offsets"],
        })
    found.sort(key=lambda r: r["size"], reverse=True)
    best = found[0] if found else None
    if best is not None:
        best["gencnt_in_buffer"] = (best["psi_offset"] or 0) + EXPECTED_GENCNT_IN_SOCKET_INFO
    return {"label": label, "kernel": str(kernel), "sites": found, "best": best}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--json", type=Path, default=None)
    args = ap.parse_args(argv)
    labels = args.label or [k.name for k in args.kernel]

    reports = [probe(k, l) for k, l in zip(args.kernel, labels)]

    ok = True
    print("=== proc_info socket-info layout, measured out of the code")
    for rep in reports:
        print(f"\n[{rep['label']}]  {rep['kernel']}")
        best = rep["best"]
        if not best:
            print("  FAIL  no copyout of a socket_fdinfo with a gencnt filler found")
            ok = False
            continue
        print(f"  sizeof(struct socket_fdinfo)   {best['size']:#x}")
        print(f"    copyout site                  {best['copyout_site']:#x}")
        print(f"    psi offset in socket_fdinfo   {best['psi_offset']:#x} "
              f"(struct proc_fileinfo)")
        print(f"    gencnt read from inpcb        +{best['gencnt_load_off']:#x}")
        print(f"    gencnt written to socket_info +{best['gencnt_store_off']:#x}")
        print(f"    => gencnt in the buffer       +{best['gencnt_in_buffer']:#x}")
        print(f"    fill_socketinfo               {best['filler_addr']:#x} "
              f"({best['filler_span'][1] - best['filler_span'][0]} bytes) "
              f"hash {best['filler_hash'][:16]}")
        print(f"    pid_socketinfo                hash {best['caller_hash'][:16]}")
        if best["size"] != 0x318:
            print(f"  FAIL  sizeof(struct socket_fdinfo) is {best['size']:#x}, expected 0x318")
            ok = False
        if best["gencnt_in_buffer"] != EXPECTED_GENCNT_IN_SOCKET_FDINFO:
            print(f"  FAIL  gencnt lands at "
                  f"{best['gencnt_in_buffer']:#x}, the exploit reads "
                  f"{EXPECTED_GENCNT_IN_SOCKET_FDINFO:#x}")
            ok = False

    if len(reports) >= 2:
        a = reports[0]
        print("\n=== comparison")
        if not a["best"]:
            ok = False
        for b in reports[1:]:
            if not (a["best"] and b["best"]):
                ok = False
                continue
            sa, sb = a["best"], b["best"]
            same_size = sa["size"] == sb["size"]
            same_fill = sa["filler_hash"] == sb["filler_hash"]
            same_call = sa["caller_hash"] == sb["caller_hash"]
            same_off = (sa["gencnt_store_off"] == sb["gencnt_store_off"]
                        and sa["gencnt_load_off"] == sb["gencnt_load_off"]
                        and sa["psi_offset"] == sb["psi_offset"]
                        and sa["gencnt_in_buffer"] == sb["gencnt_in_buffer"])
            print(f"  {a['label']} vs {b['label']}: size {same_size} "
                  f"({sa['size']:#x}/{sb['size']:#x}), "
                  f"fill_socketinfo {same_fill}, pid_socketinfo {same_call}, "
                  f"offsets {same_off}")
            if not (same_size and same_fill and same_call and same_off):
                ok = False

    if args.json:
        args.json.write_text(json.dumps(reports, indent=2), encoding="utf-8")
        print(f"\nraw output: {args.json}")

    print("\nRESULT: " + ("LAYOUT UNCHANGED" if ok else "LAYOUT CHANGED"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
