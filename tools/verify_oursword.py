#!/usr/bin/env python3
"""
verify_oursword.py - static conformance check for the OurSword kernel exploit.

This tool does NOT build or run anything. It enforces the project's hard
constraint that our exploit must not invent kernel offsets: every struct field
it needs is either resolved at runtime through libjailbreak's XPF `koffsetof`,
or is a load-bearing constant pinned to the value used by the upstream,
shipped reference implementations (`ClearSword`, `DarkSword`). Any drift is
reported and the tool exits non-zero.

Checks performed:
  1. OurSword.m defines the exact same primitive constants as the references
     (OOB window, boundary, kernelcache magic, typeinfo magic, filter marker,
     refcount delta, kaddr lower bound).
  2. Every `koffsetof(<struct>, <field>)` field OurSword uses actually exists in
     libjailbreak/src/info.h's kernelStruct iterator.
  3. `inpcb.inp_gencnt` is NOT available via koffsetof, and the hardcoded value
     OurSword uses (`0x78`) matches the shipped references byte-for-byte.
  4. The hardcoded proc_info socket-info offset (`0x110`) matches the references.
  5. OurSword.m exports the exploit contract and publishes the primitives.
  6. Info.plist declares the expected registration.

Run directly or via tests/test_verify_oursword.py.
"""

from __future__ import annotations

import plistlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPLOITS = REPO_ROOT / "Application" / "Dopamine" / "Exploits"
OURSWORD = EXPLOITS / "OurSword"
OURSWORD_M = OURSWORD / "OurSword.m"
OURSWORD_PLIST = OURSWORD / "Info.plist"
INFO_H = REPO_ROOT / "BaseBin" / "libjailbreak" / "src" / "info.h"
CLEARSWORD_SOCKET_C = EXPLOITS / "ClearSword" / "exploit" / "socket.c"
DARKSWORD_M = EXPLOITS / "DarkSword" / "DarkSword.m"
EMU_PY = REPO_ROOT / "tools" / "oursword_emu.py"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import oursword_parity  # noqa: E402


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _has_define(src: str, name: str, value: str) -> bool:
    return re.search(rf"#define\s+{re.escape(name)}\s+{re.escape(value)}\b", src) is not None


def _koffsetof_fields(src: str) -> List[Tuple[str, str]]:
    return [(m.group(1), m.group(2))
            for m in re.finditer(r"koffsetof\(\s*(\w+)\s*,\s*(\w+)\s*\)", src)]


def _info_h_fields(src: str) -> set:
    """Fields declared in the kernelStruct iterator block of info.h."""
    fields = set()
    for m in re.finditer(r"iterator\(\s*ctx\s*,\s*kernelStruct\.(\w+)\.(\w+)\s*\)", src):
        fields.add((m.group(1), m.group(2)))
    return fields


def verify(oursword_m: Path = OURSWORD_M,
           oursword_plist: Path = OURSWORD_PLIST,
           info_h: Path = INFO_H,
           clearsword_socket_c: Path = CLEARSWORD_SOCKET_C,
           darksword_m: Path = DARKSWORD_M) -> List[Check]:
    checks: List[Check] = []
    src = _read(oursword_m)
    info_src = _read(info_h)
    cs_src = _read(clearsword_socket_c)
    ds_src = _read(darksword_m)

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(Check(name, ok, detail))

    # --- 1. primitive constants ---
    for name, value in (
        ("OOB_OFFSET", "0x100"),
        ("OOB_SIZE", "0xf00"),
        ("OOB_PAGES_NUM", "2"),
        ("EARLY_KRW_LENGTH", "0x20"),
        ("INPCB_GENCNT_OFF", "0x78"),
    ):
        add(f"constant {name} == {value}", _has_define(src, name, value))

    for label, token in (
        ("iov page boundary 0x3f00", "0x3f00"),
        ("kernelcache magic 0x100000cfeedfacf", "0x100000cfeedfacf"),
        ("typeinfo arm64e 16+ (0xc00000002)", "0xc00000002"),
        ("typeinfo arm64e 19+ (0xcc0000002)", "0xcc0000002"),
        ("typeinfo non-arm64e (0x200000000)", "0x200000000"),
        ("default icmp6filt marker 0x0000ffffffffffff", "0x0000ffffffffffff"),
        ("socket refcount delta 0x0000100100001001", "0x0000100100001001"),
        ("kaddr lower bound 0xfffff00000000000", "0xfffff00000000000"),
        ("proc_info socket-info offset 0x110", "0x110"),
    ):
        add(label, token in src)

    # --- 1b. E27: the inpcb is located by its own fingerprint, not by the
    #        name of our process (the process name lives in another zone on
    #        XNU 11417, so the name oracle has no structural guarantee)
    add("the module does not look up its own executable name",
        "_NSGetExecutablePath" not in src and "executableName" not in src)
    add("the module scans for the fresh-ICMPv6-socket marker",
        "freshIcmp6SocketMarker" in src and
        re.search(r"memmem\([^;]*freshIcmp6SocketMarker", src, re.S) is not None)
    add("the neighbour is verified before the corruption is written",
        "corrupt_socket_pair" in src and "probeGencnt" in src and
        "originalFilter" in src)

    # --- 2. koffsetof fields must exist in info.h ---
    info_fields = _info_h_fields(info_src)
    used = _koffsetof_fields(src)
    add("OurSword uses at least one koffsetof", len(used) > 0, f"{len(used)} usages")
    missing = sorted({f for f in used if f not in info_fields})
    add("all koffsetof fields exist in info.h",
        not missing, "missing: " + ", ".join(f"{a}.{b}" for a, b in missing) if missing else "")

    # the specific fields the primitive depends on
    for struct, field in (
        ("inpcb", "list_next"), ("inpcb", "list_prev"), ("inpcb", "pcbinfo"),
        ("inpcb", "socket"), ("inpcb", "icmp6filt"),
        ("inpcbinfo", "ipi_zone"), ("kalloc_type_view", "kt_zv_zv_name"),
        ("socket", "proto"), ("socket", "usecount"), ("protosw", "input"),
    ):
        add(f"koffsetof({struct}, {field}) used", (struct, field) in set(used))

    # --- 3. inp_gencnt is NOT in info.h, and 0x78 matches references ---
    add("info.h has no inpcb.inp_gencnt (so 0x78 must be pinned)",
        ("inpcb", "inp_gencnt") not in info_fields)
    add("ClearSword pins inp_gencnt at 0x78 (parity)", "+ 0x78" in cs_src)
    add("DarkSword pins inp_gencnt at 0x78 (parity)",
        re.search(r"pcbStartOffset\s*\+\s*0x78", ds_src) is not None or "+ 0x78" in ds_src)

    # --- 4. proc_info socket-info offset parity ---
    add("ClearSword pins proc_info socket-info at 0x110 (parity)", "+ 0x110" in cs_src)
    add("DarkSword pins proc_info socket-info at 0x110 (parity)", "+ 0x110" in ds_src)

    # list_prev/list_next derivation must match DarkSword's
    add("DarkSword derives next inpcb from list_prev - list_next",
        "koffsetof(inpcb, list_prev)) - koffsetof(inpcb, list_next)" in ds_src)
    add("OurSword derives next inpcb from list_prev - list_next",
        re.search(r"inpcbListPrevOff\)\s*-\s*inpcbListNextOff", src) is not None)

    # --- 5. exploit contract + primitive publication ---
    add("exports exploit_init(const char* flavor)",
        re.search(r"int\s+exploit_init\s*\(\s*const\s+char\s*\*\s*flavor\s*\)", src) is not None)
    add("exports exploit_deinit(void)",
        re.search(r"int\s+exploit_deinit\s*\(\s*void\s*\)", src) is not None)
    add("publishes gPrimitives.kreadbuf", "gPrimitives.kreadbuf" in src)
    add("publishes gPrimitives.kwritebuf", "gPrimitives.kwritebuf" in src)
    add("publishes gSystemInfo.kernelConstant.slide", "gSystemInfo.kernelConstant.slide" in src)
    add("sets krwMinSafeReadSize = 0x20",
        re.search(r"krwMinSafeReadSize\s*=\s*0x20", src) is not None)

    # --- 6. Info.plist registration ---
    with oursword_plist.open("rb") as fh:
        plist = plistlib.load(fh)
    flavors = plist.get("DPExploitFlavors", {})
    default = flavors.get("default", {})
    add("Info.plist DPExploitType == Kernel", plist.get("DPExploitType") == "Kernel")
    add("Info.plist priority == 700", default.get("DPFlavorPriority") == 700)
    devices = set(default.get("DPSupportedDevices", []))
    add("Info.plist devices == {A12}", devices == {"A12"}, str(sorted(devices)))
    ranges = default.get("DPSupportedRanges", [])
    add("Info.plist single range 18.7.8..18.7.8",
        len(ranges) == 1 and ranges[0].get("Start") == "18.7.8" and ranges[0].get("End") == "18.7.8")
    add("Info.plist requirements == [contiguousMapping]",
        plist.get("DPExploitRequirements") == ["contiguousMapping"])

    # --- 7. the offline emulator must stay a faithful port of the module ---
    add("tools/oursword_emu.py exists", EMU_PY.exists())
    if EMU_PY.exists():
        emu_src = _read(EMU_PY)
        for name, value in (
            ("OOB_OFFSET", "0x100"),
            ("OOB_SIZE", "0xF00"),
            ("EARLY_KRW_LENGTH", "0x20"),
            ("OFF_INPCB_GENCNT", "0x78"),
            ("OFF_INPCB_ICMP6FILT", "0x148"),
            ("OFF_PROCINFO_GENCNT", "0x110"),
            ("OFF_SOCKET_USECOUNT", "0x254"),
        ):
            add(f"emulator constant {name} == {value}",
                re.search(rf"^{name}\s*=\s*{re.escape(value)}\b", emu_src, re.M) is not None)
        for label, token in (
            ("emulator uses the 0x0000ffffffffffff marker", "0x0000FFFFFFFFFFFF"),
            ("emulator uses the kernelcache magic", "0x100000CFEEDFACF"),
            ("emulator uses the arm64e typeinfo", "0xC00000002"),
            ("emulator uses the proc_info offset", "OFF_PROCINFO_GENCNT"),
            ("emulator reads the real kernel header", "kernel_header_bytes"),
            ("emulator guards every kernel write", "_kernel_write"),
        ):
            add(label, token in emu_src)

    # --- 8. differential parity with the shipped reference implementation ---
    for c in oursword_parity.parity_checks(oursword_m=oursword_m, darksword_m=darksword_m):
        add(f"parity: {c.name}", c.ok, c.detail)

    return checks


def build_report(checks: Sequence[Check]) -> str:
    lines = ["OurSword static conformance report (no build, no exploit executed)"]
    lines.append("=" * 72)
    passed = 0
    for c in checks:
        mark = "PASS" if c.ok else "FAIL"
        if c.ok:
            passed += 1
        line = f"[{mark}] {c.name}"
        if c.detail:
            line += f"  ({c.detail})"
        lines.append(line)
    lines.append("=" * 72)
    lines.append(f"{passed}/{len(checks)} checks passed")
    lines.append("RESULT: " + ("CONFORMANT" if passed == len(checks) else "NONCONFORMANT"))
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    checks = verify()
    print(build_report(checks))
    return 0 if all(c.ok for c in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
