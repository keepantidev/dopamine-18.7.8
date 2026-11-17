#!/usr/bin/env python3
"""
verify_ipa_payload.py - prove that an IPA really carries the current exploit module.

The port ships a prebuilt framework inside the app bundle, so "the source is
correct" and "the IPA contains that source" are two different claims.  The CI
build is the only place where the second one can be checked, and it has to be
checked mechanically: a stale framework in the bundle is indistinguishable
from a working one at the source level.

The check is a string-level diff between the module source and the binary in
the bundle:

  * every log literal in the current source must be present in the binary -
    this catches a bundle built from an older commit;
  * every log literal of the pre-E27 module must be absent - this catches a
    bundle that still carries the old, process-name-scanning implementation;
  * the scan marker must be materialised as a 64-bit constant.

Usage:
  python tools/verify_ipa_payload.py --ipa artifacts/ci-XXXX/Dopamine.ipa \
      --source Application/Dopamine/Exploits/OurSword/OurSword.m
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

OURSWORD = "Payload/Dopamine.app/Frameworks/OurSword.framework/OurSword"
DARKSWORD = "Payload/Dopamine.app/Frameworks/DarkSword.framework/DarkSword"

# the marker the module scans for (inpcb + 0x150 of a freshly created ICMPv6
# socket); it must exist as a literal in the binary, not be recomputed
MARKER = 0x0000FFFFFFFFFFFF

# log literals of the pre-E27 module: the old implementation picked its
# neighbour by process name and printed these lines
LEGACY_LITERALS = [
    "[-] found old PCB page",
    "[-] found freed PCB page",
    "[-] found last PCB",
    "[i] corrupting icmp6filter pointer...",
    "[-] no rw socket after control socket idx",
    "[i] inpListNextPointer: %#llx",
]

# strings that must never appear: the reverse memmem helper was dropped in
# favour of the marker scan
FORBIDDEN_SUBSTRINGS = [
    "reverse_memmem",
]


def source_literals(path: Path) -> List[str]:
    """Every C string literal of a source file, escapes resolved."""
    text = path.read_text(encoding="utf-8", errors="replace")
    out = []
    for m in re.finditer(r'"(?:[^"\\\n]|\\.)*"', text):
        try:
            val = ast.literal_eval(m.group(0))
        except Exception:
            continue
        if val and val.strip():
            out.append(val)
    # de-duplicate, keep order
    seen = set()
    uniq = []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


def is_log_literal(s: str) -> bool:
    """The literals that end up in the binary's __cstring as log messages."""
    return s.startswith("[i]") or s.startswith("[-]") or "our" in s.lower()


def check_binary(blob: bytes, literals: List[str], label: str) -> Tuple[bool, List[str]]:
    missing = []
    for s in literals:
        if not is_log_literal(s):
            continue
        if s.encode("utf-8") not in blob:
            missing.append(s)
    return (not missing), missing


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ipa", required=True, type=Path)
    ap.add_argument("--source", required=True, type=Path,
                    help="the module source that must be inside the bundle")
    args = ap.parse_args(argv)

    if not args.ipa.exists():
        print(f"FAIL  no IPA at {args.ipa}")
        return 1

    ok = True
    with zipfile.ZipFile(args.ipa) as z:
        names = set(z.namelist())
        if OURSWORD not in names:
            print(f"FAIL  {OURSWORD} is not in the bundle")
            return 1
        blob = z.read(OURSWORD)
        dark = z.read(DARKSWORD) if DARKSWORD in names else b""

    print(f"=== {args.ipa}")
    print(f"  OurSword.framework/OurSword  {len(blob)} bytes  "
          f"sha256 {hashlib.sha256(blob).hexdigest()[:16]}")
    if dark:
        print(f"  DarkSword.framework/DarkSword {len(dark)} bytes  "
              f"sha256 {hashlib.sha256(dark).hexdigest()[:16]}")

    literals = source_literals(args.source)
    print(f"  source literals: {len(literals)}")

    present_ok, missing = check_binary(blob, literals, "OurSword")
    if missing:
        ok = False
        print(f"  FAIL  {len(missing)} log literal(s) of the source are not in the binary:")
        for s in missing:
            print(f"          {s!r}")
    else:
        print("  PASS  every log literal of the source is in the binary")

    legacy_hits = [s for s in LEGACY_LITERALS if s.encode() in blob]
    if legacy_hits:
        ok = False
        print(f"  FAIL  the binary still carries {len(legacy_hits)} pre-E27 literal(s):")
        for s in legacy_hits:
            print(f"          {s!r}")
    else:
        print("  PASS  no pre-E27 (process-name oracle) literal is in the binary")

    bad = [s for s in FORBIDDEN_SUBSTRINGS if s.encode() in blob]
    if bad:
        ok = False
        print(f"  FAIL  forbidden substring(s): {bad}")
    else:
        print("  PASS  no forbidden helper is in the binary")

    if struct.pack("<Q", MARKER) in blob:
        print(f"  PASS  scan marker 0x{MARKER:016x} is materialised")
    else:
        ok = False
        print(f"  FAIL  scan marker 0x{MARKER:016x} is not in the binary")

    print("\nRESULT: " + ("PAYLOAD MATCHES SOURCE" if ok else "PAYLOAD IS STALE"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
