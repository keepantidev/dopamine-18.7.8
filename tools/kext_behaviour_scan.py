#!/usr/bin/env python3
"""
kext_behaviour_scan.py - which kext changed *behaviourally* between builds.

`kext_diff.py` hashes a kext's whole body: any Apple change flags the member.
`kext_layout_diff.py` says which segment moved.  Neither separates a field
offset shift from a real code change.

This tool disassembles every member's `__TEXT_EXEC` in every build of a
ladder, splits it into functions, hashes each normalized (relocation
tolerant) body, and reports per member how many functions actually changed
between consecutive builds.  A member whose function count changed by zero
has not changed behaviour at all - the exploit's entry points into it are
still exactly the same code.

Usage:
  python tools/kext_behaviour_scan.py \
      --kernel a.decompressed --label 18.7.1 \
      --kernel b.decompressed --label 18.7.2
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kext_diff import parse_fileset  # noqa: E402
from kext_func_diff import child_segments_full, split_functions, disassemble  # noqa: E402
from kernel_tu_diff import normalize  # noqa: E402

import hashlib  # noqa: E402


def member_functions(data: bytes, name: str) -> Optional[Dict[str, int]]:
    """hash -> count of functions with that hash, for one member."""
    for e in parse_fileset(data):
        if e["name"] != name:
            continue
        segs = {s["name"]: s for s in child_segments_full(data, e["fileoff"])}
        seg = segs.get("__TEXT_EXEC")
        if seg is None or seg["filesize"] == 0:
            return {}
        off = seg["fileoff"]
        blob = data[off:off + seg["filesize"]]
        base = seg["vmaddr"]
        counts: Dict[str, int] = {}
        for st, en in split_functions(blob, base):
            lines = disassemble(blob, base, st, en)
            if not lines:
                continue
            h = hashlib.sha256("\n".join(normalize(lines, st, en)).encode()).hexdigest()
            counts[h] = counts.get(h, 0) + 1
        return counts
    return None


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", action="append", required=True, type=Path)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--only", default=None, help="substring filter on member name")
    ap.add_argument("--quiet", action="store_true",
                    help="only print members with a behavioural change")
    args = ap.parse_args(argv)
    labels = args.label or [f"k{i}" for i in range(len(args.kernel))]
    if len(labels) != len(args.kernel):
        print("error: --label count must match --kernel count", file=sys.stderr)
        return 1

    tables = []
    names = None
    for path, label in zip(args.kernel, labels):
        data = path.read_bytes()
        members = [e["name"] for e in parse_fileset(data)]
        if names is None:
            names = members
        table = {}
        for n in members:
            if args.only and args.only not in n:
                continue
            c = member_functions(data, n)
            if c is None:
                continue
            table[n] = c
        tables.append(table)
        print(f"[{label}] {len(table)} members hashed", flush=True)

    common = sorted(set(tables[0]) & set(tables[-1]))
    print(f"\n{'member':<44}" + "".join(f"{labels[i + 1]:>12}" for i in range(len(labels) - 1)))
    changed_members = 0
    for n in common:
        row = []
        total_changed = 0
        for i in range(len(tables) - 1):
            a, b = tables[i][n], tables[i + 1][n]
            keys = set(a) | set(b)
            diff = sum(max(0, b.get(k, 0) - a.get(k, 0)) + max(0, a.get(k, 0) - b.get(k, 0))
                       for k in keys)
            row.append(diff)
            total_changed += diff
        if total_changed == 0:
            if not args.quiet:
                print(f"{n:<44}" + "".join(f"{v:>12}" for v in row))
            continue
        changed_members += 1
        print(f"{n:<44}" + "".join(f"{v:>12}" for v in row) + "   *")

    print(f"\nmembers with a behavioural change somewhere in the ladder: "
          f"{changed_members}/{len(common)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
