#!/usr/bin/env python3
"""Resolve the external references of two explicit code windows, and bound a function.

E30 compared two 1972-byte windows of the `mach_vm_map` flags gate and reported
44 differing lines "with external/data addresses retained".  Retaining them is
what makes the windows differ; this tool resolves each one instead:

  * a `bl`/`b` whose target is outside the window is paired with the
    counterpart function of the other build (exact normalized body, else the
    mnemonic skeleton), so "different address" becomes "same callee, moved";
  * an `adrp` is resolved to the address the window builds from it, and the
    bytes the window reads at that address are compared between builds;
  * every other differing immediate is reported with its delta, so a moved
    struct field is named as a shift of that size rather than as a change.

The verdict is deliberately conservative: `pair` returning a skeleton match is
reported as SKELETON, never as equality, and a data object whose bytes differ is
reported as DIFFERENT.  Nothing here is a semantic proof of the gate.

`--bounds` answers the other half of E30: the first `retab` of the large indexed
span lies 8188 bytes in, so the index's 4156-byte span is not the function.  The
bound walker decodes forward from a start address and stops where the function
ends - a terminal instruction (`ret`, `retab`, `br`, unconditional `b` out of the
window) followed by padding - which is a property of the image, not of the index.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anchor_diff import disasm  # noqa: E402
from verify_inpcb_offsets import parse_segments  # noqa: E402

HEX = re.compile(r"#?(-?0x[0-9a-fA-F]+)")
TERMINALS = ("ret", "retab", "br")
PLAIN_BRANCHES = ("b", "bl")
INDEXED_BRANCHES = ("cbz", "cbnz", "tbz", "tbnz")
PADDING_WORDS = (0x00000000, 0xD503201F)  # zero fill, `nop`
PADDING_BYTES = 16


def slice_window(data: bytes, segs: List[dict], lo: int, size: int) -> bytes:
    """The file bytes backing [lo, lo+size), or a ValueError."""
    hi = lo + size
    if size <= 0 or lo % 4 or size % 4:
        raise ValueError("window must be aligned and nonempty")
    for seg in segs:
        if seg["vmaddr"] <= lo and hi <= seg["vmaddr"] + seg["filesize"]:
            off = seg["fileoff"] + (lo - seg["vmaddr"])
            return data[off:off + size]
    raise ValueError("window %#x-%#x not inside one segment" % (lo, hi))


def decode(data: bytes, segs: List[dict], lo: int, size: int):
    return disasm(slice_window(data, segs, lo, size), lo, size)


def first_imm(op_str: str) -> Optional[int]:
    m = HEX.search(op_str)
    if not m:
        return None
    return int(m.group(1), 16)


def is_branch(mnemonic: str) -> bool:
    return (mnemonic in PLAIN_BRANCHES or mnemonic in INDEXED_BRANCHES
            or mnemonic.startswith("b."))


def branch_target(mnemonic: str, op_str: str) -> Optional[int]:
    """The label a branch goes to.

    `cbz`/`cbnz`/`tbz`/`tbnz` carry a register (and `tbz`/`tbnz` a bit number)
    before the label, so the label is the *last* immediate, not the first.
    """
    if not is_branch(mnemonic):
        return None
    if mnemonic in PLAIN_BRANCHES or mnemonic.startswith("b."):
        return first_imm(op_str)
    found = list(HEX.finditer(op_str))
    return int(found[-1].group(1), 16) if found else None


def adrp_target(addr: int, op_str: str) -> Optional[int]:
    if "#" not in op_str:
        return None
    parts = op_str.split(",")
    if len(parts) < 2:
        return None
    imm = first_imm(parts[-1])
    return None if imm is None else imm


def bytes_at(data: bytes, segs: List[dict], addr: int, width: int) -> Optional[bytes]:
    """`width` bytes at any address inside one segment - no alignment implied.

    A string literal in `__PRELINK_TEXT` is not 4-byte aligned, so the reader
    that identifies data objects cannot go through `slice_window`.
    """
    for seg in segs:
        if seg["vmaddr"] <= addr and addr + width <= seg["vmaddr"] + seg["filesize"]:
            off = seg["fileoff"] + (addr - seg["vmaddr"])
            return data[off:off + width]
    return None


def read_le(data: bytes, segs: List[dict], addr: int, width: int) -> Optional[bytes]:
    return bytes_at(data, segs, addr, width)


def _reg(op_str: str) -> Optional[str]:
    first = op_str.split(",", 1)[0].strip()
    return first or None


def resolve_adrp(insns, data, segs, index: int) -> Optional[int]:
    """The address the window builds from the `adrp` at `index`, if it can be read."""
    addr, mnemonic, ops = insns[index]
    page = adrp_target(addr, ops)
    if page is None:
        return None
    reg = _reg(ops)
    if reg is None:
        return None
    for j in range(index + 1, min(index + 9, len(insns))):
        _, mn, op = insns[j]
        if not op.startswith(reg + ","):
            continue
        imm = first_imm(op.split(",", 1)[1])
        if imm is None:
            continue
        if mn.startswith(("add", "ldr", "str")):
            return page + imm
        return page
    return page


def header_vmaddr(segs: List[dict]) -> int:
    """The vmaddr the Mach-O header sits at: prelinked pointers are offsets from it."""
    for seg in segs:
        if seg["fileoff"] == 0:
            return seg["vmaddr"]
    return min(seg["vmaddr"] for seg in segs)


def prelink_target(blob: Optional[bytes], hdr: int) -> Optional[int]:
    """Resolve a prelinked `{u32 offset from the header, u32 tag}` pointer.

    A prelinked object stores no absolute pointers; the low half is an image
    offset and the high half is a segment tag.  Anything that does not decode
    as that shape is not a pointer and yields None.
    """
    if blob is None or len(blob) < 8:
        return None
    rel, tag = struct.unpack_from("<II", blob, 0)
    if tag > 0x00FFFFFF or rel == 0:
        return None
    return hdr + rel


def _object_relative(segs: List[dict], addr: int):
    seg = _segment_of(segs, addr)
    return None if seg is None else (seg.get("name"), addr - seg["vmaddr"])


def same_slot(da: int, db: int, sa: Optional[dict], sb: Optional[dict]) -> bool:
    if sa is None or sb is None or sa.get("name") != sb.get("name"):
        return False
    return (da - sa["vmaddr"]) == (db - sb["vmaddr"])


STRING_RUN = 64


def object_run(build: dict, addr: int) -> Optional[bytes]:
    """Up to the first NUL (bounded): enough to identify a string literal."""
    blob = bytes_at(build["data"], build["segs"], addr, STRING_RUN)
    if blob is None:
        return None
    cut = blob.find(b"\x00")
    return blob[:cut + 1] if cut >= 0 else blob


def classify_pointer(a: dict, b: dict, da: int, db: int,
                     ba: Optional[bytes], bb: Optional[bytes],
                     A, B, pair) -> Tuple[str, bool]:
    """What the two slots point at.  Returns (description, resolved)."""
    target_a = prelink_target(ba, header_vmaddr(a["segs"]))
    target_b = prelink_target(bb, header_vmaddr(b["segs"]))
    if target_a is None or target_b is None:
        return "content differs and is not a prelinked pointer", False
    rel_a = _object_relative(a["segs"], target_a)
    rel_b = _object_relative(b["segs"], target_b)
    if rel_a is not None and rel_a == rel_b:
        return "points to the same object (%s+%#x)" % rel_a, True
    run_a = object_run(a, target_a)
    run_b = object_run(b, target_b)
    if run_a is not None and run_a == run_b:
        body = run_a[:-1]
        if body and all(32 <= c < 127 for c in body):
            return 'points to the same string "%s"' % body.decode("ascii"), True
        return "points to the same bytes (%d)" % len(run_a), True
    start_a = A.func_of(target_a)
    start_b = B.func_of(target_b)
    if start_a is not None and start_b is not None:
        span_b, how = pair(A, B, start_a)
        if span_b is not None and span_b[0] == start_b:
            return "points to the same code (%s match, %#x -> %#x)" % (
                how, target_a, target_b), True
    return "points to %#x vs %#x, not paired" % (target_a, target_b), False


def compare_windows(a: dict, b: dict, lo_a: int, lo_b: int, size: int) -> int:
    from vm_map_gate import load_scan, pair  # heavy, cached import

    A, B = load_scan(Path(a["path"])), load_scan(Path(b["path"]))
    ia = decode(a["data"], a["segs"], lo_a, size)
    ib = decode(b["data"], b["segs"], lo_b, size)
    print("A (18.7.8) %#x..%#x  %d instructions" % (lo_a, lo_a + size, len(ia)))
    print("B (18.7.1) %#x..%#x  %d instructions" % (lo_b, lo_b + size, len(ib)))

    counts: Dict[str, int] = {}
    unresolved: List[str] = []
    data_deltas: List[int] = []

    def note(kind: str) -> None:
        counts[kind] = counts.get(kind, 0) + 1

    for i, ((addr_a, mn_a, op_a), (addr_b, mn_b, op_b)) in enumerate(zip(ia, ib)):
        if mn_a == mn_b and op_a == op_b:
            continue
        if mn_a != mn_b:
            note("mnemonic changed")
            unresolved.append("%#x: %s %s  <->  %s %s" % (addr_a, mn_a, op_a, mn_b, op_b))
            continue

        if is_branch(mn_a):
            ta, tb = branch_target(mn_a, op_a), branch_target(mn_a, op_b)
            if ta is None or tb is None:
                note("branch without target")
                unresolved.append("%#x: %s %s / %s" % (addr_a, mn_a, op_a, op_b))
                continue
            if lo_a <= ta < lo_a + size and lo_b <= tb < lo_b + size:
                same = (ta - lo_a) == (tb - lo_b)
                note("branch inside window, same target" if same
                     else "branch inside window, DIFFERENT target")
                if not same:
                    unresolved.append("%#x: %s %#x / %#x" % (addr_a, mn_a, ta, tb))
                continue
            start_a = A.func_of(ta)
            start_b = B.func_of(tb)
            span_b, how = pair(A, B, start_a) if start_a is not None else (None, "none")
            if span_b is not None and start_b is not None and span_b[0] == start_b:
                note("call to the same function (%s match)" % how)
            else:
                note("call to an unpaired target")
                unresolved.append("%#x: %s %#x -> %#x  (pair=%s, b starts %s)" % (
                    addr_a, mn_a, ta, tb, how, hex(start_b) if start_b else "?"))
            continue

        if mn_a == "adrp":
            da = resolve_adrp(ia, a["data"], a["segs"], i)
            db = resolve_adrp(ib, b["data"], b["segs"], i)
            if da is None or db is None:
                note("adrp unresolved")
                continue
            data_deltas.append(db - da)
            sa = _segment_of(a["segs"], da)
            sb = _segment_of(b["segs"], db)
            ba = read_le(a["data"], a["segs"], da, 8)
            bb = read_le(b["data"], b["segs"], db, 8)
            if ba is not None and bb is not None and ba == bb:
                note("adrp to the same data object (same 8 bytes)")
                continue
            if same_slot(da, db, sa, sb):
                what, ok = classify_pointer(a, b, da, db, ba, bb, A, B, pair)
                note("adrp to the same slot in %s, %s" % (sa.get("name"), what))
                if not ok:
                    unresolved.append("%#x: adrp same slot, %s (A %#x, B %#x)" % (
                        addr_a, what, da, db))
                continue
            note("adrp to a slot not at the same segment offset")
            unresolved.append("%#x: adrp A %#x(%s) B %#x(%s)" % (
                addr_a, da, sa.get("name") if sa else "?", db,
                sb.get("name") if sb else "?"))
            continue

        imm_a, imm_b = first_imm(op_a), first_imm(op_b)
        if imm_a is not None and imm_b is not None and op_a.split(",")[0] == op_b.split(",")[0]:
            note("immediate moved by %#x (%s)" % (imm_a - imm_b, mn_a))
            continue
        note("operand changed")
        unresolved.append("%#x: %s %s  <->  %s" % (addr_a, mn_a, op_a, op_b))

    print("\ndiffering lines by resolution:")
    for kind in sorted(counts):
        print("  %-46s %d" % (kind, counts[kind]))
    if data_deltas:
        distinct = sorted(set(data_deltas))
        print("\nadrp data-object delta (A - B): %s" % ", ".join("%#x" % d for d in distinct))
    if unresolved:
        print("\nUNRESOLVED (%d):" % len(unresolved))
        for line in unresolved:
            print("  " + line)
    else:
        print("\nUNRESOLVED: none - every differing line is a moved reference or a "
              "moved field, at the evidence level named above")
    return 0 if not unresolved else 1


def _segment_of(segs: List[dict], addr: int) -> Optional[dict]:
    for seg in segs:
        if seg["vmaddr"] <= addr < seg["vmaddr"] + seg["filesize"]:
            return seg
    return None


def _is_padding(data: bytes, segs: List[dict], addr: int) -> bool:
    blob = read_le(data, segs, addr, PADDING_BYTES)
    if blob is None:
        return True
    return all(struct.unpack_from("<I", blob, o)[0] in PADDING_WORDS
               for o in range(0, PADDING_BYTES, 4))


def function_bounds(data: bytes, segs: List[dict], start: int,
                    limit: int = 0x40000) -> Tuple[int, int]:
    """Where the function that starts at `start` actually ends.

    An end is a terminal instruction (`ret`, `retab`, `br`, or a `b` that leaves
    the span) followed either by padding or by another function prologue
    (`pacibsp`).  This reads the image; it does not consult the function index,
    whose over-splitting is what put a 4156-byte span on an 8188-byte function.
    """
    seg = _segment_of(segs, start)
    if seg is None:
        raise SystemExit("%#x is not inside a code segment" % start)
    size = min(limit, seg["vmaddr"] + seg["filesize"] - start)
    size -= size % 4
    if size <= 0:
        raise SystemExit("%#x has no room left in its segment" % start)
    insns = decode(data, segs, start, size)
    for k, (addr, mnemonic, ops) in enumerate(insns):
        if k == 0:
            continue
        leaves = False
        if mnemonic in TERMINALS:
            leaves = True
        elif mnemonic == "b":
            target = branch_target(mnemonic, ops)
            leaves = target is not None and not (start <= target < addr + 4)
        if not leaves:
            continue
        after = addr + 4
        if k + 1 < len(insns) and insns[k + 1][1] == "pacibsp":
            return start, after
        if _is_padding(data, segs, after):
            return start, after
    return start, start + size


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel-a", required=True, type=Path)
    ap.add_argument("--label-a", required=True)
    ap.add_argument("--kernel-b", required=True, type=Path)
    ap.add_argument("--label-b", required=True)
    ap.add_argument("--window-a", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--window-b", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--bounds-a", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--bounds-b", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--size", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--limit", type=lambda s: int(s, 0), default=0x40000)
    args = ap.parse_args(argv)

    builds = []
    for path in (args.kernel_a, args.kernel_b):
        data = path.read_bytes()
        builds.append({"path": str(path), "data": data, "segs": parse_segments(data)})
    a, b = builds

    bounds: List[Optional[Tuple[int, int]]] = [None, None]
    for slot, (build, start, label) in enumerate((
            (a, args.bounds_a, args.label_a), (b, args.bounds_b, args.label_b))):
        if start is None:
            continue
        lo, hi = function_bounds(build["data"], build["segs"], start, args.limit)
        bounds[slot] = (lo, hi)
        print("[%s] function at %#x ends at %#x: %d B, %d instructions" % (
            label, lo, hi, hi - lo, (hi - lo) // 4))
    if bounds[0] and bounds[1]:
        size_a = bounds[0][1] - bounds[0][0]
        size_b = bounds[1][1] - bounds[1][0]
        print("bounds: %s" % ("same size" if size_a == size_b else
                              "DIFFERENT size (%d B in %s vs %d B in %s)" % (
                                  size_a, args.label_a, size_b, args.label_b)))

    if args.window_a is None or args.window_b is None:
        return 0
    size = args.size
    if size is None:
        if not (bounds[0] and bounds[1]):
            ap.error("--size is required unless both --bounds-a and --bounds-b are given")
        size = min(bounds[0][1] - bounds[0][0], bounds[1][1] - bounds[1][0])
    return compare_windows(a, b, args.window_a, args.window_b, size)


if __name__ == "__main__":
    raise SystemExit(main())
