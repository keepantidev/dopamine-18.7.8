#!/usr/bin/env python3
"""
zone_census.py - read the kernel's own kalloc type table out of a kernelcache.

The OurSword chain finds its target socket by scanning a physical window for
the *process name* and, right in front of it, the ICMPv6 checksum marker of a
`struct inpcb`.  The one premise that has never been checked is where the
process name comes from and why it lands next to the inpcb at all.

The kernel answers that question itself.  Every `kalloc_type`ed struct has a
static `struct kalloc_type_view` in __DATA_CONST, and that view carries

    +0x10  the zone name        (encoded as {u32 text offset, u32 0x00200000})
    +0x20  the type signature   (encoded as {u32 text offset, u32 0x00600000})
    +0x28  the flags
    +0x2C  sizeof(the type)

so a single pass over the image yields the size of every typed allocation the
kernel knows about - including `struct proc`, whose `p_comm` holds the process
name the exploit scans for.

Two allocations only share a kernel heap page if their sizes fall into the same
kalloc size class, and that table is fixed in XNU (osfmk/kern/kalloc.c,
`kt_zone_cfg`).  Every size class has its own zone
(`kalloc_type_zarray[MAX_K_ZONE(kt_zone_cfg)]`), so two allocations of
different size classes can never be neighbours - not even on the same page.
This tool therefore prints, for every typed struct in the image, the size
class it lands in - which is what makes "the process name sits next to the
inpcb" a fact rather than folklore.

Usage:
  python tools/zone_census.py --kernel kc_1878_xs.decompressed
  python tools/zone_census.py --kernel a --kernel b --json
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_runtime_offsets import (  # noqa: E402
    KC_PTR_TAG_SIGNATURE,
    KC_PTR_TAG_ZV_NAME,
    KernelCache,
)

# osfmk/kern/kalloc.c: `kt_zone_cfg[]` (XNU-11417.140.69).  Allocations are
# rounded up to the next size in this table.
KT_ZONE_CFG = [
    16, 32, 48, 64, 80, 96, 128, 160, 192, 224, 256, 288, 368, 400, 512, 576,
    768, 1024, 1152, 1280, 1664, 2048, 4096, 6144, 8192, 12288, 16384, 24576,
    32768,
]

# Fields of `struct kalloc_type_view` (osfmk/kern/kalloc.h).
VIEW_ZV_NAME = 0x10
VIEW_SIGNATURE = 0x20
VIEW_FLAGS = 0x28
VIEW_SIZE = 0x2C

# Every kalloc_type view in this build names its zone "site.<something>";
# the tag pattern the scan uses also matches ordinary pointers, so the name
# and the size are both checked before a view is accepted.
ZONE_PREFIX = "site."
MAX_TYPED_SIZE = 65536


def size_class(size: int) -> int:
    """The kalloc size class a request of `size` bytes lands in."""
    for sc in KT_ZONE_CFG:
        if size <= sc:
            return sc
    return size


def find_views(kc: KernelCache) -> List[Dict[str, object]]:
    """Every kalloc_type_view in the image, read out of the image itself."""
    tag = struct.pack("<I", KC_PTR_TAG_ZV_NAME)
    views: Dict[int, Dict[str, object]] = {}

    for seg in kc.segments:
        if seg.filesize == 0:
            continue
        blob = kc.data[seg.fileoff:seg.fileoff + seg.filesize]
        start = 0
        while True:
            at = blob.find(tag, start)
            if at < 0:
                break
            start = at + 1
            if at < 4:
                continue
            slot_off = seg.fileoff + at - 4
            lo = struct.unpack_from("<I", kc.data, slot_off)[0]
            if lo == 0 or lo >= len(kc.data):
                continue
            slot_vm = kc.off_to_vm(slot_off)
            if slot_vm is None:
                continue
            view_vm = slot_vm - VIEW_ZV_NAME
            if view_vm in views:
                continue
            base = kc.vm_to_off(view_vm)
            if base is None:
                continue

            name = kc.cstring_at_off(lo, 128)
            if not name:
                continue

            sig_raw = kc.read_u64(base + VIEW_SIGNATURE)
            sig_lo = sig_raw & 0xFFFFFFFF
            sig_hi = sig_raw >> 32
            signature = ""
            if sig_hi == KC_PTR_TAG_SIGNATURE and 0 < sig_lo < len(kc.data):
                signature = kc.cstring_at_off(sig_lo, 512)

            size = kc.read_u32(base + VIEW_SIZE)
            flags = kc.read_u32(base + VIEW_FLAGS)

            if not name.startswith(ZONE_PREFIX):
                # not a kalloc_type view: the tag pattern also hits ordinary
                # pointers, and those names are arbitrary text
                continue
            if not (0 < size <= MAX_TYPED_SIZE):
                continue

            views[view_vm] = {
                "zone": name,
                "size": size,
                "size_class": size_class(size) if size else 0,
                "flags": flags,
                "view_vmaddr": view_vm,
                "signature_len": len(signature),
                "signature": signature,
            }
    return sorted(views.values(), key=lambda v: (v["zone"], v["view_vmaddr"]))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--kernel", action="append", required=True,
                    help="decompressed kernelcache (repeatable)")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--grep", default=None,
                    help="only print zones whose name contains this substring")
    args = ap.parse_args(argv)

    report = []
    for kpath in args.kernel:
        kc = KernelCache(Path(kpath))
        views = find_views(kc)
        entry = {
            "kernel": str(kpath),
            "banner": kc.darwin_version(),
            "views": views,
            "inpcb_class": None,
            "proc_class": None,
            "same_class": None,
            "proc_task_zone_in_image": bool(kc.find_bytes(b"proc_task\x00")),
        }
        for v in views:
            if v["zone"] == "site.struct inpcb":
                entry["inpcb_class"] = v["size_class"]
            if v["zone"] == "site.struct proc":
                entry["proc_class"] = v["size_class"]
        entry["same_class"] = (entry["inpcb_class"] is not None
                               and entry["inpcb_class"] == entry["proc_class"])
        report.append(entry)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    for entry in report:
        print("== %s" % entry["kernel"])
        print("   darwin=%s  typed structs=%d" % (entry["banner"], len(entry["views"])))
        print("   struct inpcb -> size class %s" % entry["inpcb_class"])
        print("   struct proc  -> size class %s" % entry["proc_class"])
        print("   same class   -> %s" % entry["same_class"])
        print("   proc_task zone in the image -> %s"
              % entry["proc_task_zone_in_image"])
        for v in entry["views"]:
            if args.grep and args.grep not in v["zone"]:
                continue
            print("   %-44s size=%-6s class=%-6s flags=%s"
                  % (v["zone"], v["size"], v["size_class"], v["flags"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
