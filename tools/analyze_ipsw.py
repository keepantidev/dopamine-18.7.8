#!/usr/bin/env python3
"""
analyze_ipsw.py - read-only IPSW kernelcache inspector.

This tool does NOT exploit, patch, or modify anything. It opens an IPSW zip,
locates the kernelcache, unwraps the DER/`IM4P`-style container, decompresses
the LZFSE payload (when present), and reports observable Mach-O facts:

  * Mach-O magic / cputype / cpusubtype / filetype
  * segment table (name, vmaddr, vmsize, fileoff, filesize)
  * number of `LC_FILESET_ENTRY` commands (a fileset kernelcache has one per
    bundled kext, so 230 entries means "kernel + 229 kexts")
  * the embedded `Darwin Kernel Version ...` string

Everything reported is read straight out of the image; nothing is guessed.
Facts extracted with this tool are recorded in research/firmware-analysis.md.

Requires the `lzfse` PyPI module only when the payload is LZFSE-compressed
(``pip install lzfse``). Pure Apple LZSS payloads are detected but not decoded.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

# Mach-O constants
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_FILESET_ENTRY = 0x80000035

FILETYPE_NAMES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    8: "MH_BUNDLE",
    11: "MH_KEXT_BUNDLE",
    12: "MH_FILESET",
}

CPU_SUBTYPE_ARM64E = 2

DARWIN_RE = re.compile(rb"Darwin Kernel Version [^\x00]{0,120}")

# compression magics seen inside Apple kernelcache IM4P payloads
COMPRESSION_MAGICS = {
    b"bvx2": "lzfse",
    b"bvxn": "lzvn",
    b"bvx-": "lzfse (uncompressed block)",
    b"complzss": "lzss",
    b"comp": "lzss?",
}


class AnalysisError(Exception):
    pass


def read_tlv(buf: bytes, off: int) -> Tuple[int, bytes, int]:
    """Read one DER TLV. Returns (tag, value, next_offset)."""
    if off + 2 > len(buf):
        raise AnalysisError("truncated TLV header")
    tag = buf[off]
    off += 1
    length = buf[off]
    off += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or off + n > len(buf):
            raise AnalysisError("invalid DER length")
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + length > len(buf):
        raise AnalysisError("truncated TLV value")
    value = buf[off:off + length]
    return tag, value, off + length


def unwrap_im4p(data: bytes) -> Tuple[str, str, bytes]:
    """Parse the DER `SEQUENCE { IA5String type, IA5String desc, OCTET STRING }`
    wrapper used by the kernelcache. Returns (type, desc, payload)."""
    tag, seq, _ = read_tlv(data, 0)
    if tag != 0x30:
        raise AnalysisError(f"expected DER SEQUENCE (0x30), got 0x{tag:02x}")
    strings: List[str] = []
    payload: Optional[bytes] = None
    off = 0
    while off < len(seq):
        t, v, off = read_tlv(seq, off)
        if t == 0x16:  # IA5String
            strings.append(v.decode("latin1"))
        elif t == 0x04:  # OCTET STRING -> payload
            payload = v
    if payload is None:
        raise AnalysisError("no OCTET STRING payload in IM4P wrapper")
    type_ = strings[0] if len(strings) > 0 else ""
    desc = strings[1] if len(strings) > 1 else ""
    return type_, desc, payload


def detect_compression(payload: bytes) -> Optional[str]:
    for magic, name in COMPRESSION_MAGICS.items():
        if payload.startswith(magic):
            return name
    return None


def decompress_payload(payload: bytes) -> bytes:
    kind = detect_compression(payload)
    if kind is None:
        # maybe already raw Mach-O
        if payload[:4] == struct.pack("<I", MH_MAGIC_64):
            return payload
        raise AnalysisError(f"unrecognised payload prefix {payload[:8]!r}")
    if kind.startswith("lzfse") or kind == "lzvn":
        # liblzfse decodes both LZFSE (bvx2) and LZVN (bvxn) streams.
        try:
            import lzfse
        except ImportError as exc:  # pragma: no cover - environment dependent
            raise AnalysisError(
                f"payload is {kind}; install the decoder with: pip install lzfse"
            ) from exc
        return lzfse.decompress(payload)
    raise AnalysisError(f"payload compression {kind!r} is detected but not decoded")


def parse_macho(data: bytes) -> dict:
    if len(data) < 32:
        raise AnalysisError("file too small to be a Mach-O")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == MH_MAGIC_64:
        endian = "<"
    elif magic == MH_CIGAM_64:
        endian = ">"
    else:
        raise AnalysisError(f"not a 64-bit Mach-O (magic 0x{magic:08x})")

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(
        endian + "iiIIIII", data, 4
    )
    info = {
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "filetype_name": FILETYPE_NAMES.get(filetype, f"0x{filetype:x}"),
        "ncmds": ncmds,
        "segments": [],
        "fileset_entries": 0,
        "has_symtab": False,
    }
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            raise AnalysisError("truncated load command")
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise AnalysisError("invalid load command size")
        if cmd == LC_SEGMENT_64:
            name = data[off + 8:off + 24].rstrip(b"\x00").decode("latin1")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                endian + "QQQQ", data, off + 24
            )
            info["segments"].append(
                {"name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                 "fileoff": fileoff, "filesize": filesize}
            )
        elif cmd == LC_SYMTAB:
            info["has_symtab"] = True
        elif cmd == LC_FILESET_ENTRY:
            info["fileset_entries"] += 1
        off += cmdsize
    return info


def find_darwin(data: bytes) -> Optional[str]:
    m = DARWIN_RE.search(data)
    if not m:
        return None
    return m.group(0).decode("latin1").rstrip()


def find_kernelcache(zf: zipfile.ZipFile) -> str:
    names = [n for n in zf.namelist() if n.startswith("kernelcache")]
    if not names:
        raise AnalysisError("no kernelcache* member in IPSW")
    # prefer the release kernelcache over restore variants
    names.sort(key=lambda n: ("release" not in n, len(n)))
    return names[0]


def report_from_raw(label: str, raw: bytes) -> str:
    """Report for a raw kernelcache blob (contents of the zip member)."""
    lines: List[str] = []
    lines.append("IPSW kernelcache report (read-only, nothing executed)")
    lines.append("=" * 72)
    lines.append(f"source   : {label}")
    lines.append(f"size     : {len(raw)} bytes")

    type_, desc, payload = unwrap_im4p(raw)
    lines.append(f"im4p type: {type_!r}  desc: {desc!r}")
    kind = detect_compression(payload) or "none"
    lines.append(f"compression: {kind}  payload {len(payload)} bytes")

    dec = decompress_payload(payload)
    lines.append(f"decompressed: {len(dec)} bytes")

    info = parse_macho(dec)
    lines.append(
        "mach-o   : {ft} cputype=0x{ct:x} cpusubtype={cs} ncmds={n} symtab={st}".format(
            ft=info["filetype_name"], ct=info["cputype"], cs=info["cpusubtype"],
            n=info["ncmds"], st=info["has_symtab"],
        )
    )
    if info["fileset_entries"]:
        lines.append(f"fileset  : {info['fileset_entries']} LC_FILESET_ENTRY "
                     f"(kernel + {info['fileset_entries'] - 1} kexts)")
    lines.append("segments :")
    for s in info["segments"]:
        lines.append(
            "  {name:<16} vmaddr={vmaddr:#018x} vmsize={vmsize:#x} "
            "fileoff={fileoff:#x} filesize={filesize:#x}".format(**s)
        )

    darwin = find_darwin(dec)
    lines.append("")
    lines.append(f"darwin   : {darwin or 'NOT FOUND'}")
    return "\n".join(lines)


def build_report(ipsw: Path) -> str:
    lines: List[str] = []
    lines.append("IPSW kernelcache report (read-only, nothing executed)")
    lines.append("=" * 72)
    lines.append(f"ipsw     : {ipsw}")
    lines.append(f"size     : {ipsw.stat().st_size} bytes")
    with zipfile.ZipFile(ipsw) as zf:
        member = find_kernelcache(zf)
        raw = zf.read(member)
    return report_from_raw(f"{ipsw.name}:{member}", raw)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("ipsw", nargs="?", type=Path,
                        help="path to a *_Restore.ipsw / .zip")
    parser.add_argument("--raw", type=Path, metavar="KERNELCACHE",
                        help="path to a raw kernelcache (extracted im4p) instead of a zip")
    args = parser.parse_args(argv)

    if args.raw is not None:
        if not args.raw.is_file():
            print(f"error: not a file: {args.raw}", file=sys.stderr)
            return 2
        try:
            print(report_from_raw(args.raw.name, args.raw.read_bytes()))
        except (AnalysisError, zipfile.BadZipFile) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0

    if not args.ipsw or not args.ipsw.is_file():
        print("error: need an IPSW/.zip path or --raw kernelcache", file=sys.stderr)
        return 2
    try:
        print(build_report(args.ipsw))
    except (AnalysisError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
