#!/usr/bin/env python3
"""
im4p_unpack.py - unpack an Apple IM4P kernelcache blob into a raw Mach-O.

`fetch_kernelcache.py` pulls the `kernelcache.release.iphoneXX` member out of
an IPSW over HTTP range requests.  That member is an IM4P container whose
payload is LZFSE-compressed; the kernel image itself is what every analysis
tool in this repository expects (Mach-O header, segment table, fileset
entries).

This tool does that last step and nothing else: IM4P unwrap -> LZFSE decode ->
raw Mach-O on disk.  It never executes or patches anything.

Usage:
  python tools/im4p_unpack.py kc_22H124.bin -o kc_22H124.decompressed
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_ipsw import decompress_payload, detect_compression, unwrap_im4p  # noqa: E402


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("blob", type=Path, help="raw IM4P blob (zip member)")
    ap.add_argument("-o", "--out", type=Path, required=True)
    args = ap.parse_args(argv)

    raw = args.blob.read_bytes()
    type_, desc, payload = unwrap_im4p(raw)
    kind = detect_compression(payload) or "none"
    dec = decompress_payload(payload)
    args.out.write_bytes(dec)
    print(f"source      : {args.blob}")
    print(f"im4p type   : {type_!r} {desc!r}")
    print(f"compression : {kind}")
    print(f"payload     : {len(payload)} bytes")
    print(f"decompressed: {len(dec)} bytes -> {args.out}")
    print(f"sha256      : {hashlib.sha256(dec).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
