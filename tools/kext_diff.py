#!/usr/bin/env python3
"""
kext_diff.py - compare the Mach-O files bundled in two kernelcaches.

An iOS kernelcache is an MH_FILESET: the top-level Mach-O carries one
LC_FILESET_ENTRY per bundled file (the kernel itself is entry 0,
"com.apple.kernel", followed by the kexts). Each entry points at a complete
Mach-O inside the same file.

Apple's DarkSword mitigations have historically shipped in the kernel or in a
kext (IOSurface, IOMobileFramebuffer, ...), so "what did this build change on
the exploit's target" is answered by diffing the fileset members rather than
the XNU text.

Every build stamps a fresh Mach-O UUID into the header, so bodies are hashed
from the first segment onwards - the header/UUID is skipped.

Usage:
  python tools/kext_diff.py --kernel 18.7.6.decompressed --label 18.7.6 \
      --kernel 18.7.8.decompressed --label 18.7.8
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
LC_REQ_DYLD = 0x80000000
LC_FILESET_ENTRY = LC_REQ_DYLD | 0x35
LC_SEGMENT_64 = 0x19


class KextError(Exception):
    pass


def parse_fileset(data: bytes) -> List[dict]:
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        raise KextError(f"not MH_MAGIC_64 (magic {magic:#x})")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    entries: List[dict] = []
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff = struct.unpack_from("<QQ", data, off + 8)
            name = data[off + 32:off + cmdsize].split(b"\x00")[0].decode("latin1")
            entries.append({"name": name or f"entry@{off:#x}", "vmaddr": vmaddr,
                            "fileoff": fileoff})
        off += cmdsize
    return entries


def child_segments(data: bytes, base: int) -> List[Tuple[str, int, int]]:
    """Segments of the Mach-O at `base`: (name, fileoff, filesize)."""
    if base + 32 > len(data):
        return []
    magic = struct.unpack_from("<I", data, base)[0]
    if magic != MH_MAGIC_64:
        return []
    ncmds = struct.unpack_from("<I", data, base + 16)[0]
    off = base + 32
    out: List[Tuple[str, int, int]] = []
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == LC_SEGMENT_64:
            name = data[off + 8:off + 24].rstrip(b"\x00").decode("latin1")
            fileoff, filesize = struct.unpack_from("<QQ", data, off + 40)
            out.append((name, fileoff, filesize))
        off += cmdsize
    return out


def body(data: bytes, entry: dict) -> bytes:
    """The kext's own code and data.

    In a prelinked kernelcache a kext keeps only its Mach-O header in its
    __TEXT segment; the code lives in the shared __PRELINK_TEXT region and
    the data in __DATA/__DATA_CONST, while __LINKEDIT is one single blob
    shared by every kext.  Hashing the header would flag every kext as
    changed (Apple stamps a fresh UUID into each one), and hashing __LINKEDIT
    would compare the same bytes under every name, so both are excluded.
    """
    base = entry["fileoff"]
    chunks: List[Tuple[int, int]] = []
    for name, fileoff, filesize in child_segments(data, base):
        if name == "__LINKEDIT" or filesize == 0:
            continue
        if name == "__TEXT":
            header = min(0x1000, filesize)
            if filesize <= header:
                continue
            chunks.append((fileoff + header, filesize - header))
        else:
            chunks.append((fileoff, filesize))
    chunks.sort()
    return b"".join(data[off:off + size] for off, size in chunks)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--only", action="append", default=None,
                    help="only report files whose name contains this substring")
    ap.add_argument("--show-all", action="store_true",
                    help="list every fileset member, changed or not")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    tables = []
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        entries = parse_fileset(data)
        table = {}
        for e in entries:
            blob = body(data, e)
            table[e["name"]] = {"entry": e, "len": len(blob),
                                "sha": hashlib.sha256(blob).hexdigest(),
                                "blob": blob}
        tables.append((label, table, data))
        print(f"{label}: {len(entries)} fileset entries")

    (la, ta, da), (lb, tb, db) = tables[0], tables[1]
    common = set(ta) & set(tb)
    print(f"\ncommon: {len(common)}   only in {la}: {len(set(ta) - set(tb))}"
          f"   only in {lb}: {len(set(tb) - set(ta))}")

    changed = []
    for name in sorted(common):
        A, B = ta[name], tb[name]
        if A["sha"] == B["sha"]:
            continue
        changed.append(name)
        if args.show_all:
            print(f"  {name}: size {A['len']} -> {B['len']}")

    print(f"\nchanged fileset members: {len(changed)}")
    for name in changed:
        if args.only and not any(o in name for o in args.only):
            continue
        A, B = ta[name], tb[name]
        a, b = A["blob"], B["blob"]
        n = min(len(a), len(b))
        diff = sum(1 for i in range(n) if a[i] != b[i])
        first = next((i for i in range(n) if a[i] != b[i]), None)
        print(f"  {name}")
        print(f"    size {len(a)} -> {len(b)}   sha {A['sha'][:16]} -> {B['sha'][:16]}"
              f"   differing bytes {diff}" + (f" (first at +0x{first:x})" if first is not None else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
