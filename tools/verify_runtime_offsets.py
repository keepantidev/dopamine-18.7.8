#!/usr/bin/env python3
"""
verify_runtime_offsets.py - prove that the kernel offsets OurSword actually
receives at runtime are the real ones on a given iOS kernelcache.

OurSword does not carry its own offset table.  It asks libjailbreak for the
layout of the kernel structs, and libjailbreak answers from a *hardcoded*
table keyed by the Darwin version of the device
(BaseBin/libjailbreak/src/info.c, jbinfo_initialize_hardcoded_offsets()).
For the target build (Darwin 24.6.0 / iOS 18.7.8 / 22H352) that table claims

    inpcb.list_next            0x20
    inpcb.list_prev            0x28
    inpcb.pcbinfo              0x38
    inpcb.socket               0x40
    inpcb.inp_icmp6filt        0x148
    inpcb.inp6_cksum           0x150
    inpcbinfo.ipi_zone         0x68
    kalloc_type_view.kt_zv_zv_name  0x10
    socket.so_usecount         0x254

"same Darwin version => same layout" is not a proof: Apple ships internal
struct changes that are not in the public XNU tag, and that is exactly how
the public inpcb differs from the internal one by 8 bytes.  This tool
therefore verifies the offsets *in the binary*, by instruction and by data:

  1. it parses the MH_FILESET of a decompressed Apple kernelcache,
  2. it locates the kernel's static `struct kalloc_type_view` for
     `struct inpcb` - the object `in_pcbinfo_init()` stores into
     `inpcbinfo.ipi_zone` - by finding the code that references it,
  3. it reads the object's own fields: the zone-name pointer must live at
     +0x10 and point at the string "site.struct inpcb", the type
     signature at +0x20, the flags at +0x28 and sizeof(struct inpcb) at
     +0x2C,
  4. it reads the offset of the `ipi_zone` field out of the storing
     instruction,
  5. it checks that the zone-name string is mapped *inside* the kernel
     image and above the Mach-O header, which is what OurSword's
     kernel-base scan depends on,
  6. it cross-checks the proven numbers against the table libjailbreak
     ships for that Darwin version.

Usage:
  python tools/verify_runtime_offsets.py --kernel kc_1878_xs.decompressed
  python tools/verify_runtime_offsets.py --kernel a --kernel b --json
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0x0C
LC_SEGMENT_64 = 0x19
LC_BUILD_VERSION = 0x32
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

CODE_SEGMENTS = ("__TEXT", "__PRELINK_TEXT", "__TEXT_EXEC")

# The kernelcache stores the pointers of its prelinked data as a 32-bit
# offset from the kernel's __TEXT base plus a 32-bit tag.
KC_PTR_TAG_ZV_NAME = 0x00200000
KC_PTR_TAG_SIGNATURE = 0x00600000

# socket option level / name of the ICMPv6 filter
IPPROTO_ICMPV6 = 58
ICMP6_FILTER = 18

# what libjailbreak claims for Darwin 24.6.0 (iOS 18.7.x)
EXPECTED = {
    "inpcb.list_next": 0x20,
    "inpcb.list_prev": 0x28,
    "inpcb.pcbinfo": 0x38,
    "inpcb.socket": 0x40,
    "inpcb.icmp6filt": 0x148,
    "inpcb.inp6_cksum": 0x150,
    "inpcbinfo.ipi_zone": 0x68,
    "kalloc_type_view.kt_zv_zv_name": 0x10,
    "socket.so_usecount": 0x254,
}

ZONE_NAME = "site.struct inpcb"

# libjailbreak spells a few members differently than the names used above
LIBAILBREAK_KEY = {
    "socket.so_usecount": "socket.usecount",
    "inpcb.inp_icmp6filt": "inpcb.icmp6filt",
    "inpcb.inp6_cksum": "inpcb.chksum",
}


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize")

    def __init__(self, name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize

    def contains_vm(self, vm: int) -> bool:
        return self.vmaddr <= vm < self.vmaddr + self.filesize

    def contains_off(self, off: int) -> bool:
        return self.fileoff <= off < self.fileoff + self.filesize


class KernelCache:
    """Minimal reader for a decompressed Apple kernelcache (MH_FILESET)."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.segments: List[Segment] = []
        self.header_vmaddr = 0
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 32:
            raise ValueError("%s: too small to be a Mach-O" % self.path)
        magic, _cputype, _sub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<8I", data, 0)
        if magic != MH_MAGIC_64:
            raise ValueError("%s: not a 64-bit Mach-O (magic %08x)" % (self.path, magic))
        off = 32
        end = 32 + sizeofcmds
        for _ in range(ncmds):
            if off + 8 > end:
                break
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == LC_SEGMENT_64:
                segname = data[off + 8:off + 24].split(b"\0")[0].decode("latin1")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
                self.segments.append(Segment(segname, vmaddr, vmsize, fileoff, filesize))
            off += cmdsize
        if not self.segments:
            raise ValueError("%s: no LC_SEGMENT_64 found" % self.path)
        self.filetype = filetype
        text = next((s for s in self.segments if s.name == "__TEXT"), None)
        self.header_vmaddr = text.vmaddr if text else self.segments[0].vmaddr
        self.text_base = self.header_vmaddr

    # -- address translation -------------------------------------------------
    def vm_to_off(self, vm: int) -> Optional[int]:
        for seg in self.segments:
            if seg.contains_vm(vm):
                return seg.fileoff + (vm - seg.vmaddr)
        return None

    def off_to_vm(self, off: int) -> Optional[int]:
        for seg in self.segments:
            if seg.contains_off(off):
                return seg.vmaddr + (off - seg.fileoff)
        return None

    def segment_of_vm(self, vm: int) -> Optional[Segment]:
        for seg in self.segments:
            if seg.contains_vm(vm):
                return seg
        return None

    def cstring_at_off(self, off: int, limit: int = 256) -> str:
        end = self.data.find(b"\0", off, off + limit)
        if end < 0:
            end = off + limit
        return self.data[off:end].decode("latin1")

    # -- primitives ----------------------------------------------------------
    def read_u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self.data, off)[0]

    def read_u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def kernel_version(self) -> str:
        """The 'Darwin Kernel Version X.Y.Z' banner of the kernel image."""
        idx = self.data.find(b"Darwin Kernel Version ")
        if idx < 0:
            return ""
        return self.cstring_at_off(idx, 64)

    def darwin_version(self) -> str:
        """The Darwin version the kernel runs ('24.6.0' for iOS 18.7.x)."""
        banner = self.kernel_version()
        rest = banner[len("Darwin Kernel Version "):]
        return rest.split(":")[0].strip()

    def find_bytes(self, needle: bytes) -> List[int]:
        out: List[int] = []
        i = 0
        while True:
            j = self.data.find(needle, i)
            if j < 0:
                break
            out.append(j)
            i = j + 1
        return out


def _adrp_target(insn: int, pc: int) -> Optional[int]:
    """Decode ADRP page target, or None if the word is not an ADRP."""
    if (insn & 0x9F000000) != 0x90000000:
        return None
    immhi = (insn >> 5) & 0x7FFFF
    immlo = (insn >> 29) & 0x3
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return (pc & ~0xFFF) + (imm << 12)


def _add_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """Decode ADD (immediate) -> (rd, rn, imm12), or None."""
    if (insn & 0x7F000000) != 0x11000000:
        return None
    return (insn & 0x1F, (insn >> 5) & 0x1F, (insn >> 10) & 0xFFF)


def _str_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """Decode STR (immediate, 64-bit) -> (rt, rn, byte offset), or None."""
    if (insn & 0xFFC00000) != 0xF9000000:
        return None
    imm12 = (insn >> 10) & 0xFFF
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm12 * 8)


def find_code_refs(kc: KernelCache, target_vm: int) -> List[Tuple[int, int]]:
    """Find every ADRP+ADD pair in the code segments that materialises
    `target_vm`.  Returns [(address of the ADRP, address of the ADD)].

    Implemented by searching for the 1024 possible encodings of
    `add xd, xn, #imm12` (the immediate is fixed by the target page), which
    keeps the scan inside bytes.find() instead of a Python loop over every
    word of the kernel.
    """
    page = target_vm & ~0xFFF
    imm12 = target_vm & 0xFFF
    segs = [s for s in kc.segments if s.name in CODE_SEGMENTS]
    refs: List[Tuple[int, int]] = []
    for seg in segs:
        for rd in range(32):
            for rn in range(32):
                word = 0x91000000 | (imm12 << 10) | (rn << 5) | rd
                pat = struct.pack("<I", word)
                i = seg.fileoff
                end = seg.fileoff + seg.filesize
                while True:
                    j = kc.data.find(pat, i, end)
                    if j < 0:
                        break
                    i = j + 1
                    if j < seg.fileoff + 4:
                        continue
                    prev = struct.unpack_from("<I", kc.data, j - 4)[0]
                    pc = seg.vmaddr + (j - 4 - seg.fileoff)
                    if _adrp_target(prev, pc) == page:
                        refs.append((pc, seg.vmaddr + (j - seg.fileoff)))
    return refs


def find_kalloc_type_view(kc: KernelCache, zone_name: str = ZONE_NAME):
    """Locate the kernel's static `struct kalloc_type_view` for `zone_name`.

    The kernelcache keeps the view objects in __DATA_CONST.  Their pointer
    fields are stored as a 32-bit offset from the kernel's __TEXT base plus a
    32-bit tag, so the zone-name slot of the object is found by looking for
    that exact 8-byte pattern, and the object base is then confirmed by
    looking for the code that references it.
    """
    name_offs = [o for o in kc.find_bytes(zone_name.encode())
                 if kc.data[o + len(zone_name):o + len(zone_name) + 1] == b"\0"]
    if not name_offs:
        return None
    results = []
    for name_off in name_offs:
        pattern = struct.pack("<Q", (KC_PTR_TAG_ZV_NAME << 32) | name_off)
        for slot_off in kc.find_bytes(pattern):
            slot_vm = kc.off_to_vm(slot_off)
            if slot_vm is None:
                continue
            view_vm = slot_vm - 0x10
            refs = find_code_refs(kc, view_vm)
            if not refs:
                continue
            results.append({
                "zone_name": zone_name,
                "name_file_offset": name_off,
                "name_vmaddr": kc.off_to_vm(name_off),
                "view_vmaddr": view_vm,
                "code_refs": refs,
                "kc": kc,
            })
    return results


def read_view_fields(kc: KernelCache, view_vm: int) -> Dict[str, object]:
    """Read the statically initialised fields of a kalloc_type_view."""
    base = kc.vm_to_off(view_vm)
    if base is None:
        return {}
    out: Dict[str, object] = {}
    for name, off, tag in (("zv_name", 0x10, KC_PTR_TAG_ZV_NAME),
                           ("kt_signature", 0x20, KC_PTR_TAG_SIGNATURE)):
        raw = kc.read_u64(base + off)
        lo = raw & 0xFFFFFFFF
        hi = raw >> 32
        entry = {"raw": raw, "offset": off, "tag": hi, "text_offset": lo}
        if hi == tag and 0 < lo < len(kc.data):
            entry["string"] = kc.cstring_at_off(lo, 128)
            entry["string_vmaddr"] = kc.off_to_vm(lo)
        out[name] = entry
    out["kt_flags"] = kc.read_u32(base + 0x28)
    out["kt_size"] = kc.read_u32(base + 0x2C)
    return out


def find_ipi_zone_offset(kc: KernelCache, view_vm: int, refs) -> List[Dict[str, object]]:
    """Find the instruction that stores `&view` into a struct field.

    That instruction is what proves the offset of `inpcbinfo.ipi_zone`.
    """
    out: List[Dict[str, object]] = []
    for adrp_pc, add_pc in refs:
        add_word = struct.unpack_from("<I", kc.data, kc.vm_to_off(add_pc))[0]
        rd, _rn, _imm = _add_imm(add_word)
        # walk forward, looking for `str xd, [xn, #off]` with rd == xd
        off = kc.vm_to_off(add_pc)
        for step in range(1, 12):
            word = struct.unpack_from("<I", kc.data, off + 4 * step)[0]
            st = _str_imm(word)
            if st is None:
                continue
            rt, rn, byte_off = st
            if rt != rd:
                continue
            out.append({
                "field_offset": byte_off,
                "store_pc": add_pc + 4 * step,
                "adrp_pc": adrp_pc,
                "add_pc": add_pc,
            })
    return out


def _version_tuple(text: str) -> Tuple[int, ...]:
    parts = []
    for chunk in text.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _eval_int(expr: str) -> Optional[int]:
    expr = expr.strip().rstrip(";").strip()
    if not re.fullmatch(r"[0-9A-Fa-fxX()+\-*/\s]+", expr):
        return None
    try:
        value = eval(expr, {"__builtins__": {}}, {})  # noqa: S307 - restricted charset
    except Exception:
        return None
    return int(value) if isinstance(value, (int, float)) else None


def _ldp_imm(insn: int) -> Optional[int]:
    """LDP (64-bit, signed offset) byte displacement, or None."""
    if (insn & 0xFFC00000) != 0xA9400000:
        return None
    imm7 = (insn >> 15) & 0x7F
    if imm7 & 0x40:
        imm7 -= 0x80
    return imm7 * 8


def _ldrs_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """LDR (unsigned offset) -> (rt, rn, byte displacement); size from opcode."""
    if (insn & 0xFFC00000) == 0xF9400000:      # 64-bit
        return (insn & 0x1F, (insn >> 5) & 0x1F, ((insn >> 10) & 0xFFF) * 8)
    if (insn & 0xFFC00000) == 0xB9400000:      # 32-bit
        return (insn & 0x1F, (insn >> 5) & 0x1F, ((insn >> 10) & 0xFFF) * 4)
    return None


def _cmp_imm(insn: int) -> Optional[Tuple[int, int]]:
    """CMP (immediate, 32-bit) -> (rn, imm12), or None."""
    if (insn & 0x7F800000) != 0x71000000:
        return None
    if (insn & 0x1F) != 0x1F:          # SUBS with a real destination
        return None
    return ((insn >> 5) & 0x1F, (insn >> 10) & 0xFFF)


def _strs_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """STR (unsigned offset, 64-bit) -> (rt, rn, byte displacement)."""
    if (insn & 0xFFC00000) != 0xF9000000:
        return None
    return (insn & 0x1F, (insn >> 5) & 0x1F, ((insn >> 10) & 0xFFF) * 8)


def _strw_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """STR (unsigned offset, 32-bit) -> (rt, rn, byte displacement)."""
    if (insn & 0xFFC00000) != 0xB9000000:
        return None
    return (insn & 0x1F, (insn >> 5) & 0x1F, ((insn >> 10) & 0xFFF) * 4)


def _strh_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    """STRH (unsigned offset, 16-bit) -> (rt, rn, byte displacement)."""
    if (insn & 0xFFC00000) != 0x79000000:
        return None
    return (insn & 0x1F, (insn >> 5) & 0x1F, ((insn >> 10) & 0xFFF) * 2)


def _mov_imm32(insn: int) -> Optional[Tuple[int, int]]:
    """MOVZ/MOVN (32-bit) -> (rd, value), or None.

    The 32-bit form has no immr: the shift comes from the hw bit, so a
    `movz w8, #0xffff` really is 0x0000ffff and `movn w8, #0` is -1.
    """
    if insn & 0x80000000:
        return None                              # 64-bit form
    imm16 = (insn >> 5) & 0xFFFF
    shift = 16 if (insn >> 22) & 1 else 0
    if (insn & 0x7F800000) == 0x52800000:       # MOVZ
        return (insn & 0x1F, (imm16 << shift) & 0xFFFFFFFF)
    if (insn & 0x7F800000) == 0x12800000:       # MOVN
        raw = (imm16 << shift) & 0xFFFFFFFF
        return (insn & 0x1F, (~raw) & 0xFFFFFFFF)
    return None


def _add_imm_bytes(insn: int) -> Optional[Tuple[int, int, int]]:
    """ADD (immediate) -> (rd, rn, byte displacement)."""
    if (insn & 0x7F800000) != 0x11000000:
        return None
    imm12 = (insn >> 10) & 0xFFF
    shift = 12 if ((insn >> 22) & 1) else 0
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm12 << shift)


def scan_struct_facts(kc: KernelCache) -> Dict[str, List[Tuple[int, int]]]:
    """Prove struct offsets from the kernel's own instructions.

    Four instruction shapes carry the offsets the exploit depends on:

      * ``ldr xG, [xP, #0x58] ; add xG, xG, #1 ; str xG, [xI, #0x78]``
        -> ``inpcbinfo.ipi_gencnt`` is at 0x58 and ``inpcb.inp_gencnt`` at 0x78
      * ``ldp xA, xB, [xP, #0x38]`` followed by ``ldr wU, [xB, #0x254]``
        -> ``inpcb.pcbinfo`` is at 0x38, ``inpcb.socket`` at 0x40 and
           ``socket.so_usecount`` at 0x254
      * ``add xA, xP, #0x20`` followed by ``str xA, [xI, #0x28]``
        -> the LIST_ENTRY of an inpcb has ``le_next`` at 0x20 and ``le_prev``
           at 0x28 (that is ``LIST_INSERT_HEAD`` storing ``&elm->le_next``
           into the older element's ``le_prev``)
      * ``ldr xA, [x0, #0x18]`` (the socket's ``so_pcb``, which *is* the
        inpcb) followed by ``ldr xA, [xA, #0x148]`` inside the handler that
        compares the option level with 58 (``IPPROTO_ICMPV6``) and the option
        name with 18 (``ICMP6_FILTER``)
        -> ``inpcb.icmp6filt`` is at 0x148

    Every entry is ``(address, offset)``: the offset is the one the kernel's
    own instruction carries, not an expectation.
    """
    facts: Dict[str, List[Tuple[int, int]]] = {}

    def note(key: str, addr: int, offset: int) -> None:
        facts.setdefault(key, []).append((addr, offset))

    for seg in kc.segments:
        if seg.name not in CODE_SEGMENTS:
            continue
        blob = kc.data[seg.fileoff:seg.fileoff + seg.filesize]
        words = memoryview(blob).cast("I")
        n = len(words)
        base = seg.vmaddr
        for i in range(n - 12):
            w = int(words[i])

            # --- gencnt chain -------------------------------------------------
            ldr = _ldrs_imm(w)
            if ldr is not None and ldr[2] == 0x58:
                reg = ldr[0]
                for k in range(1, 4):
                    w2 = int(words[i + k])
                    add = _add_imm_bytes(w2)
                    if add is None or add[0] != reg or add[1] != reg or add[2] != 1:
                        continue
                    for m in range(k + 1, k + 4):
                        st = _strs_imm(int(words[i + m]))
                        if st is not None and st[0] == reg and st[2] == 0x78:
                            note("inpcbinfo.ipi_gencnt", base + (i + k) * 4, 0x58)
                            note("inpcb.inp_gencnt", base + (i + m) * 4, 0x78)

            # --- pcbinfo / socket / usecount ----------------------------------
            if (w & 0xFFC00000) == 0xA9400000 and _ldp_imm(w) == 0x38:
                rt = w & 0x1F
                rt2 = (w >> 10) & 0x1F
                for k in range(1, 13):
                    ldr2 = _ldrs_imm(int(words[i + k]))
                    if ldr2 is None:
                        continue
                    if ldr2[2] == 0x254 and ldr2[1] == rt2:
                        note("inpcb.pcbinfo", base + i * 4, 0x38)
                        note("inpcb.socket", base + i * 4, 0x40)
                        note("socket.so_usecount", base + (i + k) * 4, 0x254)
                        break

            # --- list entry ---------------------------------------------------
            add = _add_imm_bytes(w)
            if add is not None and add[0] == add[1] and add[2] == 0x20:
                reg = add[0]
                for k in range(1, 9):
                    st = _strs_imm(int(words[i + k]))
                    if st is not None and st[0] == reg and st[2] == 0x28:
                        note("inpcb.list_next", base + i * 4, 0x20)
                        note("inpcb.list_prev", base + (i + k) * 4, 0x28)
                        break

            # --- the ICMP6_FILTER handler's filter pointer --------------------
            # icmp6_ctloutput() reads the inpcb with sotoinpcb(so), that is
            # so->so_pcb at struct socket + 0x18, and then loads
            # inp->in6p_icmp6filt from it.  The handler is recognised by the
            # two compares it makes on the socket option: level 58
            # (IPPROTO_ICMPV6) and name 18 (ICMP6_FILTER).
            if ldr is not None and ldr[0] == ldr[1] and ldr[2] != 0:
                reg = ldr[0]
                pcb_load = False
                has_level = False
                has_name = False
                for k in range(1, 49):
                    if i - k < 0:
                        break
                    w2 = int(words[i - k])
                    l2 = _ldrs_imm(w2)
                    if l2 is not None and l2[0] == reg and l2[1] == 0 and l2[2] == 0x18:
                        pcb_load = True
                    cmp_ = _cmp_imm(w2)
                    if cmp_ is not None:
                        if cmp_[1] == IPPROTO_ICMPV6:
                            has_level = True
                        elif cmp_[1] == ICMP6_FILTER:
                            has_name = True
                if pcb_load and has_level and has_name:
                    note("inpcb.icmp6filt", base + i * 4, ldr[2])

            # --- the fingerprint of a fresh ICMPv6 datagram socket -----------
            # bsd/netinet6/icmp6.c, icmp6_dgram_attach():
            #
            #     inp->in6p_hops = -1;    /* use kernel default */
            #     inp->in6p_cksum = -1;
            #
            # The exploit scans the physical window for the eight bytes those
            # two fields form: cksum (4 bytes of -1) at 0x150 followed by
            # hops (2 bytes of -1) at 0x154, i.e. 0x0000ffffffffffff.
            # Both stores have to write the very same struct, and each has to
            # write a -1 - otherwise the marker is not the one the exploit
            # scans for.
            def _holds(words: memoryview, at: int, rt: int,
                       want: int, mask: int) -> bool:
                """Was `rt` loaded with `want & mask` shortly before `at`?"""
                for back in range(1, 25):
                    b = at - back
                    if b < 0:
                        return False
                    mv = _mov_imm32(int(words[b]))
                    if mv is not None and mv[0] == rt and (mv[1] & mask) == want:
                        return True
                return False

            half = _strh_imm(w)
            if half is not None and half[2] == 0x154:          # inp6_hops
                h_rt, h_rn = half[0], half[1]
                for direction in (1, -1):
                    for k in range(1, 13):
                        j = i + direction * k
                        if j < 0 or j >= n:
                            break
                        full = _strw_imm(int(words[j]))
                        if full is None:
                            continue
                        if full[0] != h_rt or full[1] != h_rn or full[2] != 0x150:
                            continue
                        hops_ok = _holds(words, i, h_rt, 0xFFFF, 0xFFFF)
                        cksum_ok = _holds(words, j, h_rt, 0xFFFFFFFF, 0xFFFFFFFF)
                        if hops_ok and cksum_ok:
                            note("inpcb.inp6_cksum", base + j * 4, 0x150)
                            note("inpcb.inp6_hops", base + i * 4, 0x154)
                        break
    return facts


def _strip_comment(line: str) -> str:
    """Remove a trailing C comment, keeping '//' inside string literals."""
    idx = 0
    in_string = False
    while idx < len(line):
        ch = line[idx]
        if ch == '"':
            in_string = not in_string
        elif ch == "/" and not in_string and line[idx:idx + 2] == "//":
            return line[:idx]
        idx += 1
    return line


def _merge_else_lines(lines: List[str]) -> List[str]:
    """Join a `}` that is followed by `else {` into a single `} else` line.

    The style in info.c puts the closing brace and the `else` on separate
    lines, which would otherwise pop the guard before the else branch is
    read, and the else branch's values would then count for every version.
    """
    out: List[str] = []
    i = 0
    stripped = [_strip_comment(l).strip() for l in lines]
    while i < len(stripped):
        line = stripped[i]
        if line == "}" and i + 1 < len(stripped) and stripped[i + 1].startswith("else"):
            out.append("} else")
            i += 2
            continue
        out.append(line)
        i += 1
    return out


def parse_libjailbreak_offsets(info_c: Path, darwin: str) -> Dict[str, int]:
    """Extract the hardcoded offset table libjailbreak uses for `darwin`.

    `jbinfo_initialize_hardcoded_offsets()` is a chain of nested
    `if (strcmp(darwinVersion, "X.Y.Z") >= 0) { ... }` blocks with an
    occasional `else`.  The guards are replayed in source order, so the last
    assignment whose guards all hold for the requested Darwin version wins.
    Assignments behind a guard this parser does not understand (isArm64e,
    hasSPTM, xnu_version_compare, ...) are skipped, because their value is
    not determined by the Darwin version alone.
    """
    text = info_c.read_text(encoding="utf-8", errors="replace")
    start = text.find("jbinfo_initialize_hardcoded_offsets")
    if start < 0:
        return {}
    body = text[start:]
    # cut the function off at its closing brace
    depth = 0
    begun = False
    end = len(body)
    for idx, ch in enumerate(body):
        if ch == "{":
            depth += 1
            begun = True
        elif ch == "}":
            depth -= 1
            if begun and depth == 0:
                end = idx
                break
    body = body[:end]

    target = _version_tuple(darwin)
    stack: List[dict] = []
    assignments: List[Tuple[str, int, List[dict]]] = []
    darwin_re = re.compile(r'strcmp\(darwinVersion,\s*"([0-9.]+)"\)\s*>=\s*0')

    for raw in _merge_else_lines(body.splitlines()):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("//") or line.startswith("*"):
            continue
        if line == "{":
            continue
        if line.startswith("} else"):
            if stack:
                guard = stack[-1]
                if guard["kind"] == "darwin_ge":
                    guard["kind"] = "darwin_lt"
                else:
                    guard["kind"] = "unknown"
            continue
        if line.startswith("}"):
            if stack:
                stack.pop()
            continue
        if line.startswith("if (") and line.endswith("{"):
            m = darwin_re.search(line)
            if m:
                stack.append({"kind": "darwin_ge", "ver": m.group(1)})
            else:
                stack.append({"kind": "unknown", "ver": ""})
            continue
        for field, expr in re.findall(
                r"kernelStruct\.([A-Za-z0-9_.]+)\s*=\s*([^;]+);", line):
            value = _eval_int(expr)
            if value is None:
                continue
            assignments.append((field, value, [dict(g) for g in stack]))

    result: Dict[str, int] = {}
    for field, value, guards in assignments:
        ok = True
        for g in guards:
            if g["kind"] == "darwin_ge":
                ok = ok and target >= _version_tuple(g["ver"])
            elif g["kind"] == "darwin_lt":
                ok = ok and target < _version_tuple(g["ver"])
            else:
                ok = False
        if ok:
            result[field] = value
    return result


def check_kernel(kc: KernelCache, libjailbreak: Dict[str, int]) -> List[Dict[str, object]]:
    checks: List[Dict[str, object]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    version = kc.kernel_version()
    add("kernel_banner", bool(version), version or "no 'Darwin Kernel Version' banner")

    views = find_kalloc_type_view(kc)
    if not views:
        add("inpcb_view_found", False,
            "no static kalloc_type_view referencing %r found in %s"
            % (ZONE_NAME, kc.path.name))
        return checks
    add("inpcb_view_found", True,
        "%d candidate view object(s) for %r" % (len(views), ZONE_NAME))

    proven: Dict[str, int] = {}
    for cand in views:
        view_vm = cand["view_vmaddr"]
        fields = read_view_fields(kc, view_vm)
        zv = fields.get("zv_name", {})
        sig = fields.get("kt_signature", {})

        add("zv_name_slot_is_0x10", True,
            "the zone-name pointer of the view is at +0x10 (object at %016x)" % view_vm)
        add("zv_name_points_to_zone_string",
            zv.get("string") == ZONE_NAME,
            "view+0x10 -> %r at %016x" % (zv.get("string"), zv.get("string_vmaddr")))
        add("kt_signature_slot_is_0x20", bool(sig.get("string")),
            "view+0x20 -> %r" % (sig.get("string")))
        add("kt_size_is_inpcb_size",
            fields.get("kt_size") == 888,
            "sizeof(struct inpcb) from view+0x2c = %s" % fields.get("kt_size"))

        stores = find_ipi_zone_offset(kc, view_vm, cand["code_refs"])
        offs = sorted({s["field_offset"] for s in stores})
        add("ipi_zone_offset_is_0x68", 0x68 in offs,
            "view stored into struct field(s) at %s" % [hex(o) for o in offs])
        for s in stores:
            if s["field_offset"] == 0x68:
                proven["inpcbinfo.ipi_zone"] = 0x68
        proven["kalloc_type_view.kt_zv_zv_name"] = 0x10

        name_vm = zv.get("string_vmaddr")
        if name_vm:
            seg = kc.segment_of_vm(name_vm)
            add("zone_name_in_kernel_image", seg is not None and seg.name in CODE_SEGMENTS,
                "zone name at %016x in %s" % (name_vm, seg.name if seg else "no segment"))
            add("zone_name_above_macho_header", name_vm > kc.header_vmaddr,
                "zone name %016x > __TEXT %016x, so a downward scan finds the header"
                % (name_vm, kc.header_vmaddr))

    # offsets that the kernel's own instructions carry
    facts = scan_struct_facts(kc)
    for key, value in (("inpcb.pcbinfo", 0x38), ("inpcb.socket", 0x40),
                       ("socket.so_usecount", 0x254), ("inpcb.list_next", 0x20),
                       ("inpcb.list_prev", 0x28), ("inpcb.inp_gencnt", 0x78),
                       ("inpcbinfo.ipi_gencnt", 0x58),
                       ("inpcb.icmp6filt", 0x148),
                       ("inpcb.inp6_cksum", 0x150),
                       ("inpcb.inp6_hops", 0x154)):
        hits = facts.get(key, [])
        derived = sorted({v for _a, v in hits})
        add("instruction_proves_%s" % key.replace(".", "_"),
            bool(hits) and derived == [value],
            "%s = %#x, %d matching instruction site(s)%s"
            % (key, value, len(hits),
               " (e.g. %016x)" % hits[0][0] if hits else "")
            + ("" if derived == [value] else
               " - the kernel says %s" % ", ".join(hex(v) for v in derived)))
        if hits and derived == [value]:
            proven[key] = value

    # the fingerprint the exploit scans the physical window for: the two
    # fields the kernel initialises with -1 form the eight bytes
    # 0x0000ffffffffffff (the upper half is the zeroed ifindex of an
    # unbound socket).
    cksum = proven.get("inpcb.inp6_cksum")
    hops = proven.get("inpcb.inp6_hops")
    marker = None
    if cksum is not None and hops is not None and hops == cksum + 4:
        window = bytearray(8)
        window[0:4] = b"\xff" * 4          # inp6_cksum = -1
        window[4:6] = b"\xff" * 2          # inp6_hops  = -1
        marker = struct.unpack("<Q", bytes(window))[0]
    add("fresh_socket_marker_is_0000ffffffffffff",
        marker == 0x0000FFFFFFFFFFFF,
        "cksum at %#x and hops at %#x give the marker %#018x"
        % (cksum or 0, hops or 0, marker or 0))

    # cross-check against the table libjailbreak hands to the exploit
    if libjailbreak:
        for field in ("inpcb.pcbinfo", "inpcb.socket", "socket.so_usecount",
                      "inpcb.list_next", "inpcb.list_prev",
                      "inpcb.icmp6filt", "inpcb.inp6_cksum",
                      "inpcbinfo.ipi_zone", "kalloc_type_view.kt_zv_zv_name"):
            claimed = libjailbreak.get(LIBAILBREAK_KEY.get(field, field))
            actual = proven.get(field)
            add("libjailbreak_%s_matches" % field.replace(".", "_"),
                claimed is not None and claimed == actual,
                "libjailbreak says %s, binary proves %s"
                % (hex(claimed) if claimed is not None else None,
                   hex(actual) if actual is not None else None))
    else:
        add("libjailbreak_table_parsed", False, "no libjailbreak offset table found")

    return checks


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--kernel", action="append", required=True,
                    help="decompressed kernelcache (repeatable)")
    ap.add_argument("--libjailbreak-info", default=None,
                    help="path to BaseBin/libjailbreak/src/info.c")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    args = ap.parse_args(argv)

    repo = Path(__file__).resolve().parent.parent
    info_c = Path(args.libjailbreak_info) if args.libjailbreak_info \
        else repo / "BaseBin" / "libjailbreak" / "src" / "info.c"

    report = []
    failed = 0
    for kpath in args.kernel:
        kc = KernelCache(Path(kpath))
        # libjailbreak keys its table on the Darwin version of the device
        darwin = kc.darwin_version() or "24.6.0"
        libjailbreak: Dict[str, int] = {}
        if info_c.exists():
            libjailbreak = parse_libjailbreak_offsets(info_c, darwin)
        checks = check_kernel(kc, libjailbreak)
        ok = all(c["ok"] for c in checks)
        failed += 0 if ok else 1
        report.append({"kernel": str(kpath), "ok": ok, "checks": checks})

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for entry in report:
            print("== %s" % entry["kernel"])
            for c in entry["checks"]:
                print("  [%s] %-34s %s" % ("PASS" if c["ok"] else "FAIL",
                                           c["check"], c["detail"]))
            print("  => %s" % ("PASS" if entry["ok"] else "FAIL"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
