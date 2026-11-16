#!/usr/bin/env python3
"""
kext_timeline.py - when did each bundled kext change, across a ladder of builds?

`kext_diff.py` answers "which members differ between these two builds".
This tool answers the question that matters when a mitigation is suspected to
have landed somewhere in a window of releases: *at which release* did each
member change?

An iOS kernelcache is an MH_FILESET: the top-level Mach-O carries one
LC_FILESET_ENTRY per bundled file (the kernel itself is entry 0,
"com.apple.kernel", followed by the kexts).  Every build stamps a fresh
Mach-O UUID into each header and shares one `__LINKEDIT` blob, so members are
hashed from their own code+data segments only (header/UUID and __LINKEDIT
excluded).

For every member the tool prints the chain of releases in which its hash
changed, so a mitigation that shipped in exactly one release is visible as a
single step in that member's row.

Usage:
  python tools/kext_timeline.py \
      --kernel kc_1871.decompressed --label 18.7.1 \
      --kernel kc_22H124.decompressed --label 18.7.2 \
      --kernel kc_1878_xs.decompressed --label 18.7.8 \
      [--only IOSurface] [--changed-only]
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kext_diff import body, parse_fileset  # noqa: E402


def collect(path: Path) -> Dict[str, dict]:
    data = path.read_bytes()
    out: Dict[str, dict] = {}
    for e in parse_fileset(data):
        blob = body(data, e)
        out[e["name"]] = {
            "len": len(blob),
            "sha": hashlib.sha256(blob).hexdigest(),
            "blob": blob,
        }
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--only", action="append", default=None,
                    help="only report members whose name contains this substring")
    ap.add_argument("--changed-only", action="store_true",
                    help="only print members that changed at least once")
    ap.add_argument("--bytes", action="store_true",
                    help="also print the number of differing bytes per step")
    args = ap.parse_args(argv)

    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    builds: List[tuple] = []
    for path, label in zip(args.kernel, labels):
        builds.append((label, collect(path)))
        print(f"{label}: {len(builds[-1][1])} fileset entries", flush=True)

    names = set()
    for _, t in builds:
        names |= set(t)
    common = set.intersection(*[set(t) for _, t in builds])

    print(f"\nmembers present in all {len(builds)} builds: {len(common)}")
    for label, t in builds:
        missing = set(t) - common
        if missing:
            print(f"  {label}: extra-only members: {sorted(missing)}")

    print("\nmember".ljust(46) + "  " + "  ".join(l.ljust(9) for l in labels))
    print("-" * (46 + 2 + 11 * len(labels)))

    changed_members = []
    for name in sorted(common):
        steps: List[str] = []
        prev_sha = None
        prev_blob = None
        for label, t in builds:
            e = t[name]
            if e["sha"] != prev_sha:
                if prev_sha is not None:
                    note = ""
                    if args.bytes:
                        a, b = prev_blob, e["blob"]
                        n = min(len(a), len(b))
                        note = f" ({sum(1 for i in range(n) if a[i] != b[i])}B)"
                    steps.append(f"{label}{note}")
                else:
                    steps.append(f"{label}(base)")
                prev_sha = e["sha"]
                prev_blob = e["blob"]
        if args.changed_only and len(steps) == 1:
            continue
        changed_members.append(name)
        row = name.ljust(46)
        if args.only and not any(o in name for o in args.only):
            continue
        if len(steps) == 1:
            row += "  (never changed)"
        else:
            row += "  " + " -> ".join(steps)
        print(row)

    total_changed = sum(
        1 for name in common
        if len({t[name]["sha"] for _, t in builds}) > 1
    )
    print(f"\nmembers that changed at least once across the ladder: "
          f"{total_changed}/{len(common)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
