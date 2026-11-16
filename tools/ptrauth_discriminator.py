#!/usr/bin/env python3
"""
ptrauth_discriminator.py - reproduce clang's `ptrauth_string_discriminator`.

`OS_PTRAUTH_SIGNED_PTR(type)` in `libkern/os/base.h` expands to

    __ptrauth(ptrauth_key_process_independent_data, 1,
              ptrauth_string_discriminator(type))

so the 16-bit salt that the kernel bakes into the authentication modifier of
every signed pointer field is a pure function of the *type string*.  Knowing
that function turns the `movk xN, #SALT, lsl #48` in front of an `autda`
into a readable field name.

The algorithm is documented in clang/docs/PointerAuthentication.md:

    64-bit SipHash-2-4, seed b5d4c9eb79104a796fec8b1b428781d4 (big endian),
    result reduced to the non-zero discriminator range: (rawHash % 65535) + 1

The seed is a *big endian* byte string; SipHash consumes it as two 64-bit
little-endian words, which is what `key_le` below does.

Verified against three independent ground truths:
    "recover"       -> 0x1e02  (XNU's hardcoded PAC_DISCRIMINATOR_RECOVER,
                                 osfmk/arm64/proc_reg.h)
    "_vm_map.pmap"  -> 0x250c  (iOS 18.7.8 kernel, vm_map->pmap check)
    "task.map"      -> 0x5ef8  (iOS 18.7.8 kernel, task->map check)

Usage:
  python tools/ptrauth_discriminator.py "_vm_map.pmap"
  python tools/ptrauth_discriminator.py --kernel kc_1878_xs.decompressed
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional

MASK64 = (1 << 64) - 1

# clang/docs/PointerAuthentication.md: the constant seed of the string hash.
SEED_BYTES = bytes.fromhex("b5d4c9eb79104a796fec8b1b428781d4")
K0 = int.from_bytes(SEED_BYTES[:8], "little")
K1 = int.from_bytes(SEED_BYTES[8:], "little")


def _rotl(x: int, b: int) -> int:
    return ((x << b) | (x >> (64 - b))) & MASK64


def siphash_2_4(data: bytes, k0: int = K0, k1: int = K1) -> int:
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    def sipround() -> None:
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & MASK64
        v1 = _rotl(v1, 13) ^ v0
        v0 = _rotl(v0, 32)
        v2 = (v2 + v3) & MASK64
        v3 = _rotl(v3, 16) ^ v2
        v0 = (v0 + v3) & MASK64
        v3 = _rotl(v3, 21) ^ v0
        v2 = (v2 + v1) & MASK64
        v1 = _rotl(v1, 17) ^ v2
        v2 = _rotl(v2, 32)

    n = len(data)
    for i in range(0, n - n % 8, 8):
        m = int.from_bytes(data[i:i + 8], "little")
        v3 ^= m
        sipround()
        sipround()
        v0 ^= m

    tail_len = n % 8
    last = data[n - tail_len:] if tail_len else b""
    block = (n & 0xFF) << 56
    for i, c in enumerate(last):
        block |= c << (8 * i)
    v3 ^= block
    sipround()
    sipround()
    v0 ^= block

    v2 ^= 0xFF
    for _ in range(4):
        sipround()
    return (v0 ^ v1 ^ v2 ^ v3) & MASK64


def string_discriminator(text: str) -> int:
    """The value clang computes for `__builtin_ptrauth_string_discriminator`."""
    raw = siphash_2_4(text.encode("utf-8"))
    return (raw % 65535) + 1


# Every `XNU_PTRAUTH_SIGNED_PTR("...")` type string in xnu-11417.140.69.
XNU_SIGNED_PTR_TYPES: List[str] = [
    "_vm_map.pmap",
    "conclave.task",
    "conclave.thread",
    "cpu_data.excepstackptr",
    "cpu_data.istackptr",
    "cs_blob.csb_csm_obj",
    "cs_blob.csb_entitlements",
    "exception_action.port",
    "ext_paniclog_handle.buf_addr",
    "filedesc.fd_ofiles",
    "fileglob.fg_cred",
    "fileglob.fg_ops",
    "fileglob.fg_vn_data",
    "fileproc.fp_glob",
    "fileproc.fp_guard",
    "host.special",
    "initproc",
    "ipc_entry.ie_object",
    "ipc_entry.ie_self",
    "ipc_kobject_label.ikol_alt_port",
    "ipc_mqueue.knote",
    "ipc_mqueue.srp_owner_thread",
    "ipc_mqueue.thread_ref",
    "ipc_mqueue.turnstile",
    "ipc_port.ip_destination",
    "ipc_port.ip_pdrequest",
    "ipc_port.ip_receiver",
    "ipc_port.ip_request",
    "ipc_port.ip_splabel",
    "ipc_port.ip_twe",
    "ipc_port.kolabel",
    "ipc_port_request.ipr_hn_slot",
    "ipc_port_request.ipr_hnotify",
    "ipc_service_port_label.ispl_sblabel",
    "ipc_space.is_table",
    "ipc_space.is_task",
    "kmsg.ikm_kdata",
    "kmsg.ikm_udata",
    "kmsg.ikm_voucher_port",
    "knote.exclaves_resource",
    "knote.fp",
    "knote.ipc_port",
    "knote.ipc_pset",
    "knote.proc",
    "knote.thcall",
    "knote.thread",
    "machine_thread.kstackptr",
    "machine_thread.uNeon",
    "machine_thread.upcb",
    "mk_timer.port",
    "mk_timer.prealloc",
    "mount.mnt_vnodecovered",
    "mount.mnt_vtable",
    "mount.vfsops",
    "proc.p_pgrp",
    "proc.p_pptr",
    "proc.p_textvp",
    "task.conclave",
    "task.exclave_crash_info",
    "task.hv_task_target",
    "task.itk_bootstrap",
    "task.itk_debug_control",
    "task.itk_dyld_notify",
    "task.itk_host",
    "task.itk_registered",
    "task.itk_resource_notify",
    "task.itk_resume",
    "task.itk_self",
    "task.itk_settable_self",
    "task.itk_space",
    "task.itk_task_access",
    "task.itk_task_ports",
    "task.map",
    "task.task_debug",
    "thread.ith_kmsg",
    "thread.ith_peekq",
    "twe_pdrequest",
    "ubc_info.cs_blob",
    "ubc_info.cs_valid_bitmap",
    "ubc_info.ui_vnode",
    "uio.uio_iovbase",
    "uio.uio_iovs",
    "uthread.uu_select.ibits",
    "uthread.uu_select.obits",
    "vm_map_copy.kdata",
    "vnode.v_cred",
    "vnode.v_data",
    "vnode.v_mount",
    "vnode.v_owner",
    "vnode.v_parent",
    "vnode.vu_fifoinfo",
    "vnode.vu_socket",
    "vnode.vu_specinfo",
    "vnode.vu_ubcinfo",
]


def build_table(types: Optional[List[str]] = None) -> Dict[int, List[str]]:
    table: Dict[int, List[str]] = {}
    for t in (types if types is not None else XNU_SIGNED_PTR_TYPES):
        table.setdefault(string_discriminator(t), []).append(t)
    return table


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("strings", nargs="*", help="type strings to hash")
    ap.add_argument("--kernel", type=Path, default=None,
                    help="scan a kernel for movk discriminators and name them")
    args = ap.parse_args(argv)

    table = build_table()
    if args.strings:
        for s in args.strings:
            print(f"{s!r:36} -> 0x{string_discriminator(s):04x}")
    if args.kernel:
        from pac_field_census import scan_kernel  # noqa: E402
        counts = scan_kernel(args.kernel)
        print(f"{args.kernel.name}: {sum(counts.values())} signed-pointer accesses")
        for disc, (name, n) in sorted(counts.items(), key=lambda kv: -kv[1][1]):
            pretty = name or f"unknown(0x{disc:04x})"
            print(f"  {pretty:<34} 0x{disc:04x}  {n:>6}")
    if not args.strings and not args.kernel:
        for disc, names in sorted(table.items()):
            print(f"0x{disc:04x}  {', '.join(names)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
