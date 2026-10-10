#!/usr/bin/env python3
"""
diff_kernels.py - empirical, structural diff of two iOS kernelcaches.

Given two raw (`im4p`/LZFSE) kernelcache files, this tool decompresses both and
compares matching Mach-O segments *by logical content* (each segment blob is
compared at its own file offset, so unrelated PROLOGUE size changes do not
produce false differences).

Reported per segment (name, vmaddr, size):
  * total bytes, bytes identical at the same logical offset, % identical
  * merged list of differing runs (logical offsets + lengths, hex)
  * fuzzy containment: share of A's 64-byte chunks that also appear anywhere
    in B, and vice-versa (guards against offset-wobble from small insertions)

This is observation, not proof: byte-equality of code regions makes it likely
the surrounding functionality is unchanged, but it is not a substitute for
disassembly.

Usage:
  python tools/diff_kernels.py kc-22H31.im4p kc-22H352.im4p [--chunks 16]
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from analyze_ipsw import AnalysisError, decompress_payload, parse_macho, unwrap_im4p


def load_kernel(path: Path) -> Tuple[bytes, str]:
    raw = path.read_bytes()
    type_, desc, payload = unwrap_im4p(raw)
    dec = decompress_payload(payload)
    return dec, desc


def darwin_string(data: bytes) -> Optional[str]:
    import re
    m = re.search(rb"Darwin Kernel Version [^\x00]{0,120}", data)
    return m.group(0).decode("latin1") if m else None


def segment_blobs(macho: dict, data: bytes) -> Dict[str, bytes]:
    blobs: Dict[str, bytes] = {}
    for seg in macho["segments"]:
        fo, fs = seg["fileoff"], seg["filesize"]
        blobs[seg["name"]] = data[fo:fo + fs]
    return blobs


def differing_runs(a: bytes, b: bytes) -> List[Tuple[int, int]]:
    """Merge runs where a[i] != b[i] into (offset, length) tuples."""
    runs: List[Tuple[int, int]] = []
    start: Optional[int] = None
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            if start is None:
                start = i
        elif start is not None:
            runs.append((start, i - start))
            start = None
    if start is not None:
        runs.append((start, n - start))
    return runs


def chunk_containment(blob: bytes, other: bytes, size: int) -> Tuple[float, float]:
    """Share of `blob`'s fixed-size chunks that also occur in `other`."""
    if not blob or not other:
        return 0.0, 0.0
    if len(blob) > 96 * 1024 * 1024:
        return float("nan"), float("nan")
    a = {blob[i:i + size] for i in range(0, len(blob) - size + 1, size)}
    b = {other[i:i + size] for i in range(0, len(other) - size + 1, size)}
    if not a or not b:
        return 0.0, 0.0
    return len(a & b) / len(a), len(a & b) / len(b)


def chunk_stats(a: bytes, b: bytes, size: int) -> Tuple[int, int, int, int]:
    """(identical_chunks, prefix_same_chunks, suffix_same_chunks, longest_run)."""
    n = min(len(a), len(b)) // size
    if n == 0:
        return 0, 0, 0, 0
    same = 0
    cur = 0
    longest = 0
    for i in range(n):
        eq = a[i * size:(i + 1) * size] == b[i * size:(i + 1) * size]
        if eq:
            same += 1
            cur += 1
            if cur > longest:
                longest = cur
        else:
            cur = 0
    prefix = 0
    while (prefix + 1) * size <= len(a) and (prefix + 1) * size <= len(b) \
            and a[prefix * size:(prefix + 1) * size] == b[prefix * size:(prefix + 1) * size]:
        prefix += 1
    suffix = 0
    while (n - 1 - suffix) * size >= 0 \
            and a[(n - 1 - suffix) * size:(n - suffix) * size] == b[(n - 1 - suffix) * size:(n - suffix) * size]:
        suffix += 1
    return same, prefix, suffix, longest


def dominant_shift(a: bytes, b: bytes, chunk: int,
                   bucket: int = 0x1000, sample_every: int = 256) -> Optional[int]:
    """Estimate the dominant position delta posB-posA for aligning a into b.

    Chunk values of `b` are first-occurrence indexed; sampled chunks of `a`
    report their delta, which is bucketed (0x1000) and then refined to the
    most frequent exact (chunk-multiple) offset. Returns None if nothing
    matches.
    """
    b_first: Dict[bytes, int] = {}
    bn = len(b) // chunk
    for i in range(bn):
        v = b[i * chunk:(i + 1) * chunk]
        if v not in b_first:
            b_first[v] = i
    counts: Dict[int, int] = {}
    an = len(a) // chunk
    for i in range(0, an, sample_every):
        j = b_first.get(a[i * chunk:(i + 1) * chunk])
        if j is not None:
            d = (j - i) * chunk
            k = (d // bucket) * bucket
            counts[k] = counts.get(k, 0) + 1
    if not counts:
        return None
    best = max(counts, key=counts.get)
    exact: Dict[int, int] = {}
    for i in range(0, an, max(1, sample_every // 8)):
        j = b_first.get(a[i * chunk:(i + 1) * chunk])
        if j is not None:
            d = (j - i) * chunk
            if best <= d < best + bucket:
                exact[d] = exact.get(d, 0) + 1
    if not exact:
        return best
    return max(exact, key=exact.get)


def aligned_chunk_match(a: bytes, b: bytes, chunk: int, delta: int) -> Tuple[int, int]:
    """(matches, total) chunk-pairs equal after shifting b by `delta` (chunk-multiple)."""
    steps = delta // chunk
    an = len(a) // chunk
    bn = len(b) // chunk
    m = 0
    if steps >= 0:
        common = min(an, bn - steps)
        for i in range(common):
            if a[i * chunk:(i + 1) * chunk] == b[(i + steps) * chunk:(i + steps + 1) * chunk]:
                m += 1
    else:
        s = -steps
        common = min(an - s, bn)
        for i in range(common):
            if a[(i + s) * chunk:(i + s + 1) * chunk] == b[i * chunk:(i + 1) * chunk]:
                m += 1
    return m, common


def build_diff(pa: Path, pb: Path, chunk: int) -> str:
    da, _ = load_kernel(pa)
    db, _ = load_kernel(pb)
    ma = parse_macho(da)
    mb = parse_macho(db)
    ba = segment_blobs(ma, da)
    bb = segment_blobs(mb, db)

    lines: List[str] = []
    lines.append("Kernelcache structural diff (read-only, nothing executed)")
    lines.append("=" * 78)
    lines.append(f"A : {pa.name}  {len(da)} bytes  {darwin_string(da)}")
    lines.append(f"B : {pb.name}  {len(db)} bytes  {darwin_string(db)}")
    lines.append("")
    for name in ba:
        a = ba[name]
        b = bb.get(name)
        if b is None:
            lines.append(f"segment {name}: absent in B")
            continue
        identical = sum(1 for x, y in zip(a, b) if x == y)
        pct = 100.0 * identical / min(len(a), len(b)) if b else 0.0
        ca, cba = chunk_containment(a, b, chunk)
        same_c, pre, suf, lrun = chunk_stats(a, b, 16)
        nchunks = min(len(a), len(b)) // 16
        lines.append(f"segment {name:<16} A={len(a):#x} B={len(b):#x} "
                     f"bytes-identical={pct:.3f}%  containment({chunk}B) A->B={ca:.4f} B->A={cba:.4f}")
        lines.append(f"  16B chunks: {same_c}/{nchunks} equal; "
                     f"prefix={pre * 16:#x} suffix={suf * 16:#x} longest-run={lrun * 16:#x}")
        shift = dominant_shift(a, b, 16)
        if shift is not None:
            am, ac = aligned_chunk_match(a, b, 16, shift)
            pct_al = 100.0 * am / ac if ac else 0.0
            lines.append(f"  dominant shift {shift:#x} -> aligned 16B chunks {am}/{ac} "
                         f"equal ({pct_al:.1f}%)")
        runs = differing_runs(a, b)
        if runs:
            lines.append(f"  differing runs: {len(runs)}")
            for off, ln in runs[:40]:
                lines.append(f"    [{off:#010x}, {off + ln:#010x}) len={ln:#x}")
            if len(runs) > 40:
                lines.append(f"  ... and {len(runs) - 40} more")
        else:
            lines.append("  byte-identical")
    lines.append("")
    lines.append("note: byte-identification is not disassembly; shared code is")
    lines.append("likely, shared *bugs* must still be verified on device.")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("a", type=Path, help="reference kernelcache (e.g. 22H31)")
    parser.add_argument("b", type=Path, help="target kernelcache (e.g. 22H352)")
    parser.add_argument("--chunks", type=int, default=16,
                        help="chunk size for containment metric (default 16)")
    args = parser.parse_args(argv)

    if not args.a.is_file() or not args.b.is_file():
        print("error: both inputs must be existing files", file=sys.stderr)
        return 2
    try:
        print(build_diff(args.a, args.b, args.chunks))
    except (AnalysisError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())