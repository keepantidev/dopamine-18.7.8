#!/usr/bin/env python3
"""
ladder_provenance.py - attribute every local kernelcache to an iOS build.

An IPSW is a zip; its central directory carries the CRC32 and the size of the
kernelcache member without the payload being downloaded.  So a local blob can
be attributed to an exact iOS version by CRC32 - no guessing, no heuristics.

The tool walks a directory of `*.bin` blobs, fetches the central directory of
every requested firmware for the given device, and prints for each blob which
build it is (or that it is unknown).

Usage:
  python tools/ladder_provenance.py --device iPhone11,8 \
      --versions 18.7.1 18.7.2 18.7.3 18.7.6 18.7.7 18.7.8 18.7.9 18.7.10 \
      18.7.11 18.7.12 --dir C:/Users/keepa/Downloads/kernelcache_diff
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
import zlib
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_kernelcache import (  # noqa: E402
    find_kernelcache_entry, parse_central_dir, parse_eocd, remote_size,
)

UA = "dopamine-ladder-provenance/0.1"


def api_firmwares(device: str) -> List[dict]:
    url = f"https://api.ipsw.me/v4/device/{device}?type=ipsw"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode())
    fw = data.get("firmwares", [])
    return fw if isinstance(fw, list) else list(fw.values())


def http_get_range(url: str, start: int, end: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    req.add_header("Range", f"bytes={start}-{end - 1}")
    with urllib.request.urlopen(req, timeout=300) as resp:
        return resp.read()


def member_entry(url: str) -> Optional[dict]:
    size = remote_size(url)
    tail = http_get_range(url, max(0, size - 256 * 1024), size)
    cd_off, cd_size, _ = parse_eocd(tail, size)
    cd = http_get_range(url, cd_off, cd_off + cd_size)
    return find_kernelcache_entry(parse_central_dir(cd))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--device", default="iPhone11,8")
    ap.add_argument("--versions", nargs="+", required=True)
    ap.add_argument("--dir", type=Path, required=True)
    args = ap.parse_args()

    index: Dict[str, dict] = {}
    for fw in api_firmwares(args.device):
        url = fw.get("url", "")
        if "_Restore.ipsw" not in url:
            continue
        index.setdefault(fw.get("version", ""), {
            "url": url, "buildid": fw.get("buildid", "")})

    known: Dict[int, str] = {}
    for ver in args.versions:
        e = index.get(ver)
        if not e:
            print(f"{ver}: no Restore IPSW listed for {args.device}")
            continue
        entry = member_entry(e["url"])
        known[(entry["usize"], entry["crc"])] = \
            f"{ver} ({e['buildid']}) {entry['name']}"
        print(f"[manifest] {ver} {e['buildid']} "
              f"usize={entry['usize']} crc32={entry['crc']:#010x}")

    print()
    for blob in sorted(args.dir.glob("*.bin")):
        data = blob.read_bytes()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        hit = known.get((len(data), crc))
        state = hit if hit else "UNKNOWN"
        print(f"{blob.name:24s} size={len(data):<10d} crc32={crc:#010x}  {state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
