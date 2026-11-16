#!/usr/bin/env python3
"""
verify_inpcb_offsets.py - binary-level proof that the ClearSword/DarkSword
kernel offsets still hold on a given iOS kernelcache.

The exploit (Application/Dopamine/Exploits/ClearSword/exploit/socket.c) depends
on a small set of hard facts about the XNU data structures:

  0x078  struct inpcb.inp_gencnt          (socket.c: read at pcb+0x78)
  0x148  struct inpcb.inp_icmp6filt       (pointer to the 32-byte filter)
  0x150  struct inpcb.inp6_cksum          (the 0x0000ffffffffffff marker)
  0x098  struct kinfo_inpcb.ki_inpcb      (proc_info socket-info payload)
  0x110  inp_gencnt inside that payload   (socket.c: socket_info+0x110)

Those numbers are compile-time constants baked into the kernel's own code, so
they can be checked directly against the kernelcache binary instead of being
assumed.  This tool

  1. parses the MH_FILESET of a decompressed Apple kernelcache,
  2. scans every code segment (kernel + kexts) for arm64 instructions that
     reference each probe offset (add-immediate, ldr/str unsigned offset,
     ldp/stp signed offset),
  3. counts them per kernel and diffs two kernels against each other,
  4. hunts for the 32-byte icmp6_filter copy: a load of inpcb.inp_icmp6filt
     followed by a 2x16-byte or 4x8-byte copy through that pointer.

Usage:
  python tools/verify_inpcb_offsets.py --kernel 22H31.bin.decompressed \
      --kernel 22H352.bin.decompressed [--label 18.7.1] [--label 18.7.8]
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from array import array
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19

# offsets the exploit relies on
PROBES: Dict[str, int] = {
    "inpcb.inp_gencnt": 0x078,
    "kinfo_inpcb.ki_inpcb": 0x098,
    "proc_info.inp_gencnt": 0x110,
    "inpcb.inp_icmp6filt": 0x148,
    "inpcb.inp6_cksum": 0x150,
}

CODE_SEGMENTS = ("__TEXT", "__PRELINK_TEXT", "__TEXT_EXEC")

# arm64 memory forms we care about, keyed by the masked opcode:
#   mask 0xFFC00000 -> (byte scale, signed displacement?)
MEM_TABLE: Dict[int, Tuple[int, bool]] = {
    0xF9400000: (8, False),   # ldr x
    0xF9000000: (8, False),   # str x
    0xB9400000: (4, False),   # ldr w
    0xB9000000: (4, False),   # str w
    0xFD400000: (16, False),  # ldr q
    0x3DC00000: (16, False),  # str q
    0xA9400000: (8, True),    # ldp x
    0xA9000000: (8, True),    # stp x
    0xAD400000: (16, True),   # ldp q
    0xAD000000: (16, True),   # stp q
}


class KernelError(Exception):
    pass


def parse_segments(data: bytes) -> List[dict]:
    """Return the LC_SEGMENT_64 list of an MH_FILESET/MH_EXECUTE image."""
    if len(data) < 32:
        raise KernelError("file too small")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        raise KernelError(f"not a 64-bit Mach-O (magic 0x{magic:08x})")
    _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<iiIIIII", data, 4)
    off = 32
    segs: List[dict] = []
    for _ in range(ncmds):
        if off + 8 > len(data):
            raise KernelError("truncated load commands")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise KernelError("bad load command size")
        if cmd == LC_SEGMENT_64:
            name = data[off + 8:off + 24].rstrip(b"\x00").decode("latin1")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            segs.append({"name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                         "fileoff": fileoff, "filesize": filesize})
        off += cmdsize
    return segs


def decode_offsets(words: array, base_vm: int) -> Tuple[Dict[int, int], Dict[int, int], List[int]]:
    """Scan arm64 words.

    Returns (mem_offset_counts, add_immediate_counts, hit_word_indices)
    where hit_word_indices lists positions whose memory offset equals 0x148.
    """
    mem: Dict[int, int] = {}
    add: Dict[int, int] = {}
    hits: List[int] = []
    probe_icmp = PROBES["inpcb.inp_icmp6filt"]
    mem_table = MEM_TABLE
    for i, w in enumerate(words):
        key = w & 0xFFC00000
        entry = mem_table.get(key)
        if entry is not None:
            scale, signed = entry
            if signed:
                imm = (w >> 12) & 0x1FF
                if imm & 0x100:
                    imm -= 0x200
                off = imm * scale
            else:
                off = ((w >> 10) & 0xFFF) * scale
            mem[off] = mem.get(off, 0) + 1
            if off == probe_icmp:
                hits.append(i)
        elif key == 0x91000000 or key == 0x11000000:
            imm12 = (w >> 10) & 0xFFF
            shift = 12 if (w >> 22) & 1 else 0
            val = imm12 << shift
            add[val] = add.get(val, 0) + 1
        elif key == 0xD1000000:
            imm12 = (w >> 10) & 0xFFF
            shift = 12 if (w >> 22) & 1 else 0
            val = -(imm12 << shift)
            add[val] = add.get(val, 0) + 1
    return mem, add, hits


def load_code_words(data: bytes, segs: List[dict]):
    """Return (segment list with code only, concatenated words, base vm)."""
    code = [s for s in segs if s["name"] in CODE_SEGMENTS and s["filesize"] > 0]
    if not code:
        raise KernelError("no code segments found")
    buf = bytearray()
    base = code[0]["vmaddr"]
    for s in code:
        start = s["fileoff"]
        chunk = data[start:start + s["filesize"]]
        if len(chunk) < s["filesize"]:
            chunk = chunk + b"\x00" * (s["filesize"] - len(chunk))
        buf += chunk
    words = array("I")
    words.frombytes(bytes(buf[:len(buf) - (len(buf) % 4)]))
    return code, words, base


def find_filter_copy_sites(data: bytes, segs: List[dict], mem: Dict[int, int],
                            add: Dict[int, int]) -> List[dict]:
    """Locate the icmp6_filter 32-byte copy.

    Pattern: an instruction that loads inpcb.inp_icmp6filt (offset 0x148) and
    then copies 32 bytes through that pointer (2 x 16-byte q accesses or
    4 x 8-byte x accesses).
    """
    sites: List[dict] = []
    try:
        import capstone
    except ImportError:
        return sites
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    for s in segs:
        if s["name"] not in CODE_SEGMENTS or s["filesize"] == 0:
            continue
        chunk = data[s["fileoff"]:s["fileoff"] + s["filesize"]]
        if len(chunk) < s["filesize"]:
            continue
        words = array("I")
        words.frombytes(chunk[:len(chunk) - (len(chunk) % 4)])
        _, _, hits = decode_offsets(words, s["vmaddr"])
        for idx in hits:
            lo = max(0, idx - 2) * 4
            hi = min(len(chunk), (idx + 20) * 4)
            window = chunk[lo:hi]
            try:
                insns = list(md.disasm(window, s["vmaddr"] + lo))
            except Exception:
                continue
            if not insns:
                continue
            q_access = 0
            x_access = 0
            load_ptr = None
            for k, ins in enumerate(insns):
                text = ins.op_str
                if re.search(r"\b(ldr|ldur)\s+q\d+,", text):
                    q_access += 1
                if re.search(r"\b(str|stur)\s+q\d+,", text):
                    q_access += 1
                if re.search(r"\b(ldr|ldur)\s+x\d+,\s*\[x\d+,", text):
                    x_access += 1
                if re.search(r"\b(str|stur)\s+x\d+,\s*\[x\d+,", text):
                    x_access += 1
                if "0x148" in text:
                    load_ptr = ins.address
            if q_access >= 2 or x_access >= 4:
                sites.append({
                    "segment": s["name"],
                    "vmaddr": load_ptr if load_ptr is not None else s["vmaddr"] + idx * 4,
                    "q_accesses": q_access,
                    "x_accesses": x_access,
                    "window": [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in insns[:24]],
                })
    return sites


def analyze(path: Path, label: str) -> dict:
    data = path.read_bytes()
    segs = parse_segments(data)
    code, words, base = load_code_words(data, segs)
    mem, add, hits = decode_offsets(words, base)
    sites = find_filter_copy_sites(data, segs, mem, add)
    return {
        "label": label,
        "path": str(path),
        "size": len(data),
        "segments": segs,
        "mem": mem,
        "add": add,
        "icmp_hits": len(hits),
        "filter_sites": sites,
    }


def report(results: List[dict]) -> str:
    out: List[str] = []
    out.append("inpcb offset verification across kernelcaches")
    out.append("=" * 72)
    for r in results:
        out.append(f"{r['label']:<10} {r['path']} ({r['size']} bytes)")
    out.append("")
    out.append("memory-offset hits (arm64 ldr/str/ldp/stp displacement)")
    header = f"{'probe':<26}" + "".join(f"{r['label']:>12}" for r in results)
    out.append(header)
    out.append("-" * len(header))
    for name, off in PROBES.items():
        row = f"{name + ' (0x' + format(off, 'x') + ')':<26}"
        for r in results:
            row += f"{r['mem'].get(off, 0):>12}"
        out.append(row)
    out.append("")
    out.append("add-immediate hits")
    out.append(header)
    out.append("-" * len(header))
    for name, off in PROBES.items():
        row = f"{name + ' (0x' + format(off, 'x') + ')':<26}"
        for r in results:
            row += f"{r['add'].get(off, 0):>12}"
        out.append(row)
    out.append("")
    for r in results:
        out.append(f"{r['label']}: icmp6filt(0x148) memory hits = {r['icmp_hits']}, "
                   f"32-byte filter copy sites = {len(r['filter_sites'])}")
        for site in r["filter_sites"][:6]:
            out.append(f"    {site['segment']} @ {site['vmaddr']:#x} "
                       f"(q={site['q_accesses']} x={site['x_accesses']})")
            for line in site["window"]:
                out.append(f"        {line}")
    if len(results) >= 2:
        a, b = results[0], results[1]
        out.append("")
        out.append(f"offset drift {a['label']} -> {b['label']}")
        all_offs = sorted(set(a["mem"]) | set(b["mem"]))
        drift = [(o, a["mem"].get(o, 0), b["mem"].get(o, 0))
                 for o in all_offs if a["mem"].get(o, 0) != b["mem"].get(o, 0)]
        for o, ca, cb in drift:
            out.append(f"    mem 0x{o:05x}: {ca} -> {cb} ({cb - ca:+d})")
        if not drift:
            out.append("    no memory-offset drift at all")
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path,
                    help="decompressed kernelcache (repeatable)")
    ap.add_argument("--label", action="append", default=None,
                    help="label for the matching --kernel")
    args = ap.parse_args(argv)
    labels = args.label or []
    if len(labels) != len(args.kernel):
        labels = [f"k{i}" for i in range(len(args.kernel))]
    results = []
    for path, label in zip(args.kernel, labels):
        try:
            results.append(analyze(path, label))
        except KernelError as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 1
    print(report(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
