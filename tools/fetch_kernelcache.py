#!/usr/bin/env python3
"""
fetch_kernelcache.py - fetch just the kernelcache out of an IPSW over HTTP.

An IPSW is a zip. Its kernelcache member is only ~19 MB inside an ~8.8 GB
archive, and Apple's CDN supports HTTP Range requests. This tool therefore

  1. reads the zip end-of-central-directory (tail of the file),
  2. parses the central directory to find the kernelcache member,
  3. downloads only that member's bytes (Range requests),

instead of pulling the whole IPSW. Everything read is verified against the zip
structures; no firmware bytes are guessed.

Usage:
  python tools/fetch_kernelcache.py "https://updates.cdn-apple.com/.../Restore.ipsw" -o kc-22H31.im4p
  python tools/analyze_ipsw.py --raw kc-22H31.im4p
"""

from __future__ import annotations

import argparse
import hashlib
import io
import struct
import sys
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import List, Optional, Tuple

EOCD_SIG = b"PK\x05\x06"
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
CEN_SIG = b"PK\x01\x02"
LOC_SIG = b"PK\x03\x04"

TAIL_SIZE = 256 * 1024
USER_AGENT = "opencode-fetch-kernelcache/0.1"


class FetchError(Exception):
    pass


def http_get_range(url: str, start: int, end: int) -> bytes:
    """Fetch bytes [start, end) with a single Range request. Returns bytes."""
    req = urllib.request.Request(
        url,
        headers={"Range": f"bytes={start}-{end - 1}", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()
    except Exception as exc:
        raise FetchError(f"range request bytes={start}-{end - 1} failed: {exc}")


def remote_size(url: str) -> int:
    """Determine total size via HEAD, or a 1-byte Range as a fallback."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            length = resp.headers.get("Content-Length")
            if length is not None:
                return int(length)
    except Exception:
        pass
    body = http_get_range(url, 0, 1)
    # server must echo Content-Range: bytes 0-0/<size>
    req = urllib.request.Request(
        url, headers={"Range": "bytes=0-0", "User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            cr = resp.headers.get("Content-Range", "")
            _, _, total = cr.partition("/")
            if total.isdigit():
                return int(total)
    except Exception:
        pass
    raise FetchError(f"cannot determine remote size for {url}")


def parse_eocd(tail: bytes, total_size: int) -> Tuple[int, int, int]:
    """Return (cd_offset, cd_size, n_entries) from the zip tail.

    Handles plain EOCD and zip64 (zip64 EOCD + locator only needed when the
    canonical 32-bit fields are saturated)."""
    # scan for EOCD signature; the valid one must satisfy
    # offset + 22 + comment_length == total_size
    candidate = None
    for i in range(len(tail) - 22, -1, -1):
        if tail[i:i + 4] == EOCD_SIG:
            comment_len = struct.unpack_from("<H", tail, i + 20)[0]
            if i + 22 + comment_len == len(tail):
                candidate = (tail, i)
                break
    if candidate is None:
        raise FetchError("EOCD not found in tail")
    tailc, i = candidate
    disk_no, cd_disk, disk_entries, total_entries = struct.unpack_from("<HHHH", tailc, i + 4)
    cd_size = struct.unpack_from("<I", tailc, i + 12)[0]
    cd_offset = struct.unpack_from("<I", tailc, i + 16)[0]

    use_zip64 = (
        disk_entries == 0xFFFF or total_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF
    )
    if use_zip64:
        # locator sits immediately before the EOCD: sig + disk(start) + eocd_offset(8)
        loc = tailc.rfind(ZIP64_LOCATOR_SIG)
        if loc == -1:
            raise FetchError("zip64 EOCD expected but locator not found in tail")
        z64_off = struct.unpack_from("<Q", tailc, loc + 8)[0]
        z64 = tailc
        start = loc - 56 if z64_off >= len(tailc) else 0
        # the zip64 EOCD is 56 bytes; it is within the tail right before locator
        if start == 0:
            # locate via disk_entries/cd fields inside the 56-byte record
            blob = tailc[loc - 56:loc]
        else:
            blob = tailc[start:start + 56]
        if blob[:4] != ZIP64_EOCD_SIG:
            # fall back: re-scan for the zip64 EOCD signature near the locator
            zof = tailc.find(ZIP64_EOCD_SIG, len(tailc) - TAIL_SIZE)
            if zof == -1:
                raise FetchError("zip64 EOCD record not found next to locator")
            blob = tailc[zof:zof + 56]
        n = struct.unpack_from("<Q", blob, 32)[0]
        cd_size = struct.unpack_from("<Q", blob, 40)[0]
        cd_offset = struct.unpack_from("<Q", blob, 48)[0]
        total_entries = n
    if cd_offset == 0 or cd_size == 0 or total_entries == 0:
        raise FetchError(f"suspicious central directory (offset={cd_offset} size={cd_size} n={total_entries})")
    return cd_offset, cd_size, total_entries


def parse_central_dir(data: bytes) -> List[dict]:
    entries: List[dict] = []
    off = 0
    while off + 4 <= len(data):
        if data[off:off + 4] != CEN_SIG:
            # pad to next entry boundary (alignment to 2/4 bytes)
            off += 1
            continue
        (
            ver_made, ver_need, flags, method, mtime, mdate, crc, csize, usize,
            nlen, elen, clen, disk, iattr, eattr, loff,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, off + 4)
        if off + 46 + nlen + elen + clen > len(data):
            raise FetchError("truncated central directory entry")
        name = data[off + 46:off + 46 + nlen]
        extra = data[off + 46 + nlen:off + 46 + nlen + elen]
        # zip64 extra field 0x0001
        z64 = {}
        eo = 0
        while eo + 4 <= len(extra):
            hdr, sz = struct.unpack_from("<HH", extra, eo)
            if hdr == 0x0001:
                eo2 = eo + 4
                for field, val in (("usize", usize), ("csize", csize), ("loff", loff)):
                    if val == 0xFFFFFFFF:
                        if eo2 + 8 > eo + 4 + sz:
                            break
                        z64[field] = struct.unpack_from("<Q", extra, eo2)[0]
                        eo2 += 8
            eo += 4 + sz
        if "usize" in z64:
            usize = z64["usize"]
        if "csize" in z64:
            csize = z64["csize"]
        if "loff" in z64:
            loff = z64["loff"]
        entries.append({
            "name": name.decode("latin1"), "method": method, "flags": flags,
            "crc": crc, "csize": csize, "usize": usize, "loff": loff,
        })
        off += 46 + nlen + elen + clen
    return entries


def fetch_member(url: str, entry: dict) -> bytes:
    """Fetch + decompress one central-directory entry over Range requests."""
    loff = entry["loff"]
    # local file header: 30 bytes + name + extra
    head = http_get_range(url, loff, loff + 30)
    if head[:4] != LOC_SIG:
        raise FetchError(f"bad local header signature at {loff:#x}")
    nlen, elen = struct.unpack_from("<HH", head, 26)
    data_start = loff + 30 + nlen + elen
    data = http_get_range(url, data_start, data_start + entry["csize"])
    if entry["method"] == 0:
        body = data
    elif entry["method"] == 8:
        try:
            body = zlib.decompress(data)
        except zlib.error:
            body = zlib.decompress(data, -15)
    else:
        raise FetchError(f"unsupported compression method {entry['method']}")
    if len(body) != entry["usize"]:
        raise FetchError(
            f"size mismatch: expected {entry['usize']}, got {len(body)} "
            "(Range serving likely unsupported)"
        )
    return body


def find_kernelcache_entry(entries: List[dict]) -> dict:
    kc = [e for e in entries if e["name"].startswith("kernelcache")]
    if not kc:
        raise FetchError(f"no kernelcache member; have {[e['name'] for e in entries[:8]]}")
    kc.sort(key=lambda e: ("release" not in e["name"], len(e["name"])))
    return kc[0]


def fetch_kernelcache(url: str, out: Path) -> None:
    size = remote_size(url)
    print(f"remote size : {size} bytes")
    tail = http_get_range(url, max(0, size - TAIL_SIZE), size)
    cd_off, cd_size, n = parse_eocd(tail, size)
    print(f"central dir : offset={cd_off:#x} size={cd_size} entries={n}")
    cd = http_get_range(url, cd_off, cd_off + cd_size)
    entries = parse_central_dir(cd)
    print(f"parsed entries: {len(entries)}")
    entry = find_kernelcache_entry(entries)
    print(f"member     : {entry['name']} method={entry['method']} "
          f"csize={entry['csize']} usize={entry['usize']}")
    body = fetch_member(url, entry)
    digest = hashlib.sha256(body).hexdigest()
    print(f"downloaded : {len(body)} bytes sha256={digest}")
    out.write_bytes(body)
    print(f"wrote      : {out}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Apple CDN *_Restore.ipsw URL")
    parser.add_argument("-o", "--out", type=Path, required=True,
                        help="output path for the raw kernelcache im4p")
    args = parser.parse_args(argv)
    try:
        fetch_kernelcache(args.url, args.out)
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())