#!/usr/bin/env python3
"""
kext_layout_diff.py - per-segment drift report between two kernelcaches.

`kext_diff.py` hashes a kext's whole body, which answers "did this kext
change at all".  It cannot answer the question the exploit port actually
has to answer: *did the kext's internal layout move*, i.e. are the offsets
libjailbreak and the exploits read out of kext objects (IOSurface,
IOMobileFramebuffer, ...) still at the same place?

This tool therefore compares every fileset member segment by segment and
reports, per segment, whether the bytes are identical and how many differ.
A kext whose `__TEXT_EXEC` and `__DATA_CONST` are byte-identical has not
moved a single field: every offset the port reads out of it still holds.

Usage:
  python tools/kext_layout_diff.py \
      --kernel 18.7.1.decompressed --label 18.7.1 \
      --kernel 18.7.8.decompressed --label 18.7.8
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kext_diff import child_segments, parse_fileset  # noqa: E402


def segment_map(data: bytes, entry: dict) -> Dict[str, Tuple[int, int]]:
    out: Dict[str, Tuple[int, int]] = {}
    for name, fileoff, filesize in child_segments(data, entry["fileoff"]):
        if name == "__LINKEDIT" or filesize == 0:
            continue
        if name == "__TEXT":
            # the kext's Mach-O header lives in __TEXT; Apple stamps a fresh
            # UUID into every build, so the header is skipped
            header = min(0x1000, filesize)
            if filesize <= header:
                continue
            out[name] = (fileoff + header, filesize - header)
        else:
            out[name] = (fileoff, filesize)
    return out


def diff_bytes(a: bytes, b: bytes) -> Tuple[int, Optional[int]]:
    n = min(len(a), len(b))
    diff = 0
    first = None
    for i in range(n):
        if a[i] != b[i]:
            diff += 1
            if first is None:
                first = i
    return diff + abs(len(a) - len(b)), first


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--only", action="append", default=None,
                    help="only report members whose name contains this substring")
    ap.add_argument("--changed-only", action="store_true",
                    help="print only members with a changed segment")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    data = [p.read_bytes() for p in args.kernel]
    tables = []
    for blob, label in zip(data, labels):
        tables.append({e["name"]: e for e in parse_fileset(blob)})
        print(f"{label}: {len(tables[-1])} fileset entries")

    a, b = tables[0], tables[1]
    common = sorted(set(a) & set(b))
    print(f"\ncommon: {len(common)}   only in {labels[0]}: {len(set(a) - set(b))}"
          f"   only in {labels[1]}: {len(set(b) - set(a))}")

    changed_members = 0
    for name in common:
        if args.only and not any(o in name for o in args.only):
            continue
        sa = segment_map(data[0], a[name])
        sb = segment_map(data[1], b[name])
        rows = []
        for seg in sorted(set(sa) | set(sb)):
            if seg not in sa or seg not in sb:
                rows.append((seg, "MISSING", None, None))
                continue
            oa, na = sa[seg]
            ob, nb = sb[seg]
            diff, first = diff_bytes(data[0][oa:oa + na], data[1][ob:ob + nb])
            rows.append((seg, "identical" if diff == 0 else "CHANGED",
                         diff, first))
        member_changed = any(r[1] == "CHANGED" for r in rows)
        if member_changed:
            changed_members += 1
        if args.changed_only and not member_changed:
            continue
        print(f"\n  {name}{'  *' if member_changed else ''}")
        for seg, status, diff, first in rows:
            extra = "" if diff is None else (
                f"  {diff} bytes" + (f", first at +0x{first:x}" if first is not None else ""))
            print(f"    {seg:<16} {status}{extra}")

    print(f"\nmembers with a changed segment: {changed_members}/{len(common)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
