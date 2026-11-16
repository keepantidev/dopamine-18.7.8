#!/usr/bin/env python3
"""
devicetree_diff.py - structural diff of two Apple DeviceTree blobs.

Everything outside the kernelcache can carry a mitigation just as well as XNU
itself: the device tree describes the GPU, the IOMMU, the memory map and the
boot-time MMU setup.  This tool parses the device tree *structurally* - by
node and property name - instead of byte-wise, so a change of a single
property value is visible even when the file grows by a few bytes.

Two container formats are understood:

  * FDT (magic 0xd00dfeed) - the classic flattened device tree.
  * Apple's own device tree container, as shipped in
    `DeviceTree.d321ap.im4p`.  It is a flat list of nodes:

        node := u32 num_props
                u32 aux
                prop[num_props]

        prop := char name[32]      (NUL padded)
                u32 value_len      (bit 31 set: the value is a C string)
                u8  value[value_len]  (padded to 4 bytes)

    The `name` property of a node carries the node's name; the `aux` word is
    node specific (depth/flags) and is compared as well.

Usage
  python tools/devicetree_diff.py --a old.bin --b new.bin
  python tools/devicetree_diff.py --a old.bin --b new.bin --grep gpu
  python tools/devicetree_diff.py --a old.bin --b new.bin --json

The blobs come out of an IPSW member with
`python tools/im4p_unpack.py <member.im4p> -o out.bin`.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

FDT_BEGIN_NODE = 0x1
FDT_END_NODE = 0x2
FDT_PROP = 0x3
FDT_NOP = 0x4
FDT_END = 0x9

FDT_MAGIC = 0xD00DFEED
APPLE_NAME_SLOT = 32
APPLE_STRING_FLAG = 0x80000000


class DtbError(Exception):
    pass


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _read_str(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    if end < 0:
        raise DtbError("unterminated string")
    return data[off:end].decode("utf-8", errors="replace")


class Node:
    def __init__(self, key: str, aux: int = 0):
        self.key = key
        self.aux = aux
        self.props: List[Tuple[str, bool, bytes]] = []

    def as_map(self) -> Dict[str, bytes]:
        return {name: value for name, _, value in self.props}


def parse_fdt(data: bytes) -> Dict[str, Node]:
    if len(data) < 40:
        raise DtbError("too small to be a DTB")
    magic, totalsize, off_struct, off_strings, off_rsvmap, version, \
        last_comp, boot_cpuid, size_strings, size_struct = struct.unpack_from(
            ">10I", data, 0)
    if magic != FDT_MAGIC:
        raise DtbError(f"bad magic {magic:#x}")

    nodes: Dict[str, Node] = {}
    path: List[str] = []
    off = off_struct
    end = off_struct + size_struct

    while off < end:
        (token,) = struct.unpack_from(">I", data, off)
        off += 4
        if token == FDT_BEGIN_NODE:
            name = _read_str(data, off)
            off = _align4(off + len(name.encode()) + 1)
            path.append(name)
            key = "/" + "/".join(p for p in path if p)
            nodes.setdefault(key, Node(key))
        elif token == FDT_END_NODE:
            if path:
                path.pop()
        elif token == FDT_PROP:
            length, nameoff = struct.unpack_from(">II", data, off)
            off += 8
            value = data[off:off + length]
            off = _align4(off + length)
            prop = _read_str(data, off_strings + nameoff)
            key = "/" + "/".join(p for p in path if p)
            nodes.setdefault(key, Node(key)).props.append((prop, False, value))
        elif token == FDT_NOP:
            continue
        elif token == FDT_END:
            break
        else:
            raise DtbError(f"bad token {token:#x} at {off - 4:#x}")

    return nodes


def parse_apple(data: bytes) -> Dict[str, Node]:
    off = 0
    nodes: Dict[str, Node] = {}
    seen: Dict[str, int] = {}

    while off + 8 <= len(data):
        num_props, aux = struct.unpack_from("<II", data, off)
        off += 8
        if num_props > 0x10000:
            raise DtbError(f"implausible property count {num_props} at {off - 8:#x}")

        props: List[Tuple[str, bool, bytes]] = []
        for _ in range(num_props):
            if off + APPLE_NAME_SLOT + 4 > len(data):
                raise DtbError(f"truncated at {off:#x}")
            raw = data[off:off + APPLE_NAME_SLOT]
            off += APPLE_NAME_SLOT
            name = raw.split(b"\x00")[0].decode("utf-8", errors="replace")
            (value_len,) = struct.unpack_from("<I", data, off)
            off += 4
            is_string = bool(value_len & APPLE_STRING_FLAG)
            length = value_len & ~APPLE_STRING_FLAG
            if length > len(data):
                raise DtbError(f"implausible value length {length} at {off:#x}")
            value = data[off:off + length]
            off = _align4(off + length)
            props.append((name, is_string, value))

        node_name = None
        for name, is_string, value in props:
            if name == "name":
                node_name = value.rstrip(b"\x00").decode("utf-8", errors="replace")
                break
        key = node_name if node_name else f"#{len(nodes)}"
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            key = f"{key}#{seen[key]}"

        node = Node(key, aux)
        node.props = props
        nodes[key] = node

    return nodes


def parse(data: bytes) -> Dict[str, Node]:
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == FDT_MAGIC:
        return parse_fdt(data)
    return parse_apple(data)


def _fmt(value: bytes) -> str:
    if len(value) == 0:
        return "<empty>"
    if all(32 <= c < 127 or c == 0 for c in value):
        text = value.rstrip(b"\x00").decode("utf-8", errors="replace")
        return f'string "{text}"'
    if len(value) % 4 == 0 and len(value) <= 64:
        cells = struct.unpack(f"<{len(value) // 4}I", value)
        return "cells " + " ".join(f"{c:#x}" for c in cells)
    return "bytes " + value[:64].hex()


def diff(a: Dict[str, Node], b: Dict[str, Node]) -> Tuple[List[str], List[str], List[str]]:
    """Returns (only_in_a, only_in_b, changed lines)."""
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    changed: List[str] = []
    for key in sorted(set(a) & set(b)):
        na, nb = a[key], b[key]
        if na.aux != nb.aux:
            changed.append(f"{key} : aux : {na.aux:#x} -> {nb.aux:#x}")
        pa, pb = na.as_map(), nb.as_map()
        for prop in sorted(set(pa) | set(pb)):
            va, vb = pa.get(prop), pb.get(prop)
            if va == vb:
                continue
            if va is None:
                changed.append(f"{key} : {prop} : ADDED   {_fmt(vb)}")
            elif vb is None:
                changed.append(f"{key} : {prop} : REMOVED {_fmt(va)}")
            else:
                changed.append(f"{key} : {prop} : {_fmt(va)}  ->  {_fmt(vb)}")
    return only_a, only_b, changed


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", type=Path, required=True, help="the older device tree")
    ap.add_argument("--b", type=Path, required=True, help="the newer device tree")
    ap.add_argument("--grep", default=None,
                    help="only show nodes/properties matching this substring")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    args = ap.parse_args(argv)

    a = parse(args.a.read_bytes())
    b = parse(args.b.read_bytes())

    only_a, only_b, changed = diff(a, b)

    def keep(line: str) -> bool:
        return args.grep is None or args.grep.lower() in line.lower()

    if args.json:
        print(json.dumps({
            "a": str(args.a), "b": str(args.b),
            "nodes_a": len(a), "nodes_b": len(b),
            "only_a": only_a, "only_b": only_b, "changed": changed,
        }, indent=2))
        return 0

    print(f"A: {args.a.name}  nodes={len(a)}")
    print(f"B: {args.b.name}  nodes={len(b)}")
    print()
    if only_a:
        print(f"nodes only in A: {len(only_a)}")
        for n in only_a:
            if keep(n):
                print(f"  - {n}")
        print()
    if only_b:
        print(f"nodes only in B: {len(only_b)}")
        for n in only_b:
            if keep(n):
                print(f"  + {n}")
        print()
    print(f"changed properties: {len(changed)}")
    for line in changed:
        if keep(line):
            print(f"  * {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
