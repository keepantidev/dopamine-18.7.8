#!/usr/bin/env python3
"""
ipsw_manifest.py - compare the *file manifests* of two IPSW builds.

The kernelcache is only one member of an IPSW.  Everything else - the device
tree, the boot images, the firmware blobs - is outside the kernel image, and a
mitigation can live there just as well as in XNU.  The zip central directory
lists every member with its size and CRC32, so two manifests can be diffed
without downloading a single byte of payload: only the directory (a few KB at
the end of the file) is read.

    python tools/ipsw_manifest.py --ipsw <url> --label 18.7.1 \
                                 --ipsw <url> --label 18.7.2 \
                                 [--fetch "DeviceTree/*"] [--out dir]

`--fetch` downloads the named members (glob) from both builds and writes them
to `--out`, so a device tree or a firmware blob can be diffed byte-wise.

Usage:
  python tools/ipsw_manifest.py --ipsw URL1 --label a --ipsw URL2 --label b
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_kernelcache import (  # noqa: E402
    USER_AGENT,
    FetchError,
    fetch_member,
    http_get_range,
    parse_central_dir,
    parse_eocd,
    remote_size,
)


def read_manifest(url: str) -> List[dict]:
    """Central-directory entries of a remote zip, without downloading payload."""
    total = remote_size(url)
    tail_len = min(256 * 1024, total)
    tail = http_get_range(url, total - tail_len, total)
    cd_offset, cd_size, _ = parse_eocd(tail, total)
    cd = http_get_range(url, cd_offset, cd_offset + cd_size)
    return parse_central_dir(cd)


def download(url: str, entry: dict) -> bytes:
    return fetch_member(url, entry)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ipsw", action="append", required=True)
    ap.add_argument("--label", action="append", default=None)
    ap.add_argument("--fetch", action="append", default=None,
                    help="glob of member names to download from every build")
    ap.add_argument("--out", type=Path, default=Path("ipsw_members"))
    ap.add_argument("--only-changed", action="store_true",
                    help="print only members whose CRC32 differs")
    args = ap.parse_args(argv)
    labels = args.label or [f"b{i}" for i in range(len(args.ipsw))]
    if len(labels) != len(args.ipsw):
        print("error: --label count must match --ipsw count", file=sys.stderr)
        return 1

    manifests: List[Dict[str, dict]] = []
    for url, label in zip(args.ipsw, labels):
        entries = read_manifest(url)
        m = {e["name"]: e for e in entries}
        manifests.append(m)
        print(f"[{label}] {len(m)} members")

    a, b = manifests[0], manifests[1]
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    common = sorted(set(a) & set(b))
    changed = [n for n in common if a[n]["crc"] != b[n]["crc"]]

    print(f"\nmembers only in {labels[0]}: {len(only_a)}")
    for n in only_a:
        print(f"  - {n}  ({a[n]['usize']} bytes)")
    print(f"members only in {labels[1]}: {len(only_b)}")
    for n in only_b:
        print(f"  + {n}  ({b[n]['usize']} bytes)")
    print(f"members in both with different CRC32: {len(changed)} / {len(common)}")
    for n in changed:
        print(f"  * {n}  {a[n]['usize']} -> {b[n]['usize']} bytes  "
              f"crc {a[n]['crc']:#010x} -> {b[n]['crc']:#010x}")

    if not args.only_changed:
        print(f"\nidentical members: {len(common) - len(changed)}")
        for n in common:
            if n in changed:
                continue
            print(f"    {n}  ({a[n]['usize']} bytes)")

    if args.fetch:
        args.out.mkdir(parents=True, exist_ok=True)
        for url, label, m in zip(args.ipsw, labels, manifests):
            for name, entry in m.items():
                if not any(fnmatch.fnmatch(name, pat) for pat in args.fetch):
                    continue
                safe = name.replace("/", "__")
                dest = args.out / f"{label}__{safe}"
                try:
                    data = download(url, entry)
                except FetchError as exc:
                    print(f"  ! {label} {name}: {exc}")
                    continue
                dest.write_bytes(data)
                print(f"  saved {dest} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
