#!/usr/bin/env python3
"""
oursword_parity.py - differential static check of OurSword against DarkSword.

The offline emulator (`tools/oursword_emu.py`) models the *technique*, not the
code in `OurSword.m`, so a logic bug in the Objective-C module is invisible to
it.  This tool closes that gap the other way around: it statically compares
our module with the shipped, device-validated reference (`DarkSword.m`) and
fails whenever the two disagree on a load-bearing invariant.

What is compared:

  1. Primitive constants - OOB window geometry, the 0x3f00 page boundary, the
     hardcoded inpcb/proc_info offsets, the corrupted-filter marker, the
     refcount delta, the kernelcache magic and its typeinfo variants, the
     socket-option numbers, the primitive length.
  2. The chain's data flow - how the inpcb base is derived from the filter
     marker, how the neighbouring inpcb is derived from `list_prev`, how the
     filter pointer is repointed, which socket is the control socket and which
     is the read/write socket, and how the write is verified.
  3. The set of kernel struct fields the primitive reads and writes - it must
     be exactly the reference's set, so no extra (and PAC-protected) field is
     ever touched.
  4. The scan rule - the search loop must keep scanning the whole OOB window.
     DarkSword's own loop aborts as soon as the oracle name is found without a
     backing marker; our module must not inherit that (E25).

Nothing here is executed: the tool only reads two source files.

Run directly or via tests/test_oursword_parity.py.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPLOITS = REPO_ROOT / "Application" / "Dopamine" / "Exploits"
OURSWORD_M = EXPLOITS / "OurSword" / "OurSword.m"
DARKSWORD_M = EXPLOITS / "DarkSword" / "DarkSword.m"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


# ---------------------------------------------------------------------------
# source helpers
# ---------------------------------------------------------------------------

def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _define_value(src: str, name: str) -> Optional[int]:
    m = re.search(rf"#define\s+{re.escape(name)}\s+(0[xX][0-9a-fA-F]+|\d+)", src)
    if not m:
        return None
    return int(m.group(1), 0)


def _hex_literals(src: str) -> set:
    return {int(m.group(0), 16) for m in re.finditer(r"0[xX][0-9a-fA-F]+", src)}


def _assign_value(src: str, name: str) -> Optional[int]:
    """The value of a `name = 0x...;` assignment, if there is one."""
    m = re.search(rf"\b{re.escape(name)}\s*=\s*(0[xX][0-9a-fA-F]+|\d+)\s*;", src)
    if not m:
        return None
    return int(m.group(1), 0)


def _scan_call(src: str, open_paren: int) -> Tuple[List[str], int]:
    """Split the arguments of a call starting at `open_paren`.

    Returns the top-level argument texts and the index just past the closing
    parenthesis.  String literals are skipped so braces or commas inside them
    cannot confuse the scanner.
    """
    args: List[str] = []
    depth = 0
    i = open_paren
    start = open_paren + 1
    in_str = False
    quote = ""
    while i < len(src):
        c = src[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                in_str = False
        elif c in "\"'":
            in_str = True
            quote = c
        elif c == "(":
            depth += 1
            if depth == 1:
                start = i + 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                args.append(src[start:i])
                return args, i + 1
        elif c == "," and depth == 1:
            args.append(src[start:i])
            start = i + 1
        i += 1
    return args, len(src)


def _function_body(src: str, name: str) -> str:
    """Return the body of a C function, brace-matched from its opening brace."""
    m = re.search(rf"\b{re.escape(name)}\s*\(([^;{{]*?)\)\s*\{{", src)
    if not m:
        return ""
    start = m.end() - 1
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start + 1:i]
    return ""


def _kernel_fields(src: str, call: str) -> List[str]:
    """`struct.field` sequences addressed by every `call(...)` invocation."""
    out: List[str] = []
    for m in re.finditer(rf"\b{re.escape(call)}\s*\(", src):
        args, _ = _scan_call(src, m.end() - 1)
        if not args:
            continue
        expr = args[0]
        fields = re.findall(r"koffsetof\(\s*(\w+)\s*,\s*(\w+)\s*\)", expr)
        if not fields:
            continue
        out.append("+".join(f"{s}.{f}" for s, f in fields))
    return out


def _scan_loop(body: str) -> Tuple[str, str]:
    """(condition, body) of the marker search loop inside a function body."""
    m = re.search(r"while\s*\(\s*([^)]*searchStartIdx[^)]*)\)\s*\{", body)
    if not m:
        return "", ""
    cond = m.group(1).strip()
    start = m.end() - 1
    depth = 0
    for i in range(start, len(body)):
        if body[i] == "{":
            depth += 1
        elif body[i] == "}":
            depth -= 1
            if depth == 0:
                return cond, body[start + 1:i]
    return cond, ""


# ---------------------------------------------------------------------------
# the checks
# ---------------------------------------------------------------------------

# values that both modules must carry verbatim
SHARED_CONSTANTS: Tuple[Tuple[str, int], ...] = (
    ("OOB_OFFSET", 0x100),
    ("OOB_SIZE", 0xf00),
    ("iov page boundary", 0x3f00),
    ("inpcb inp_gencnt offset", 0x78),
    ("proc_info socket-info offset", 0x110),
    ("corrupted filter marker", 0x0000ffffffffffff),
    ("socket refcount delta", 0x0000100100001001),
    ("kernelcache magic", 0x100000cfeedfacf),
    ("typeinfo arm64e iOS16+", 0xc00000002),
    ("typeinfo arm64e iOS19+", 0xcc0000002),
    ("typeinfo non-arm64e", 0x200000000),
    ("primitive length", 0x20),
)

SHARED_DEFINES: Tuple[Tuple[str, int], ...] = (
    ("OOB_PAGES_NUM", 2),
    ("IPPROTO_ICMPV6", 58),
    ("ICMP6_FILTER", 18),
)

# the kernel fields the primitive is allowed to touch
# (list_prev and icmp6filt are read out of the OOB window, not through the
#  primitive, so they do not appear in the early_krw call set)
EXPECTED_FIELDS = {
    "inpcb.socket",
    "inpcb.list_next",
    "inpcb.pcbinfo",
    "inpcbinfo.ipi_zone",
    "kalloc_type_view.kt_zv_zv_name",
    "socket.proto",
    "socket.usecount",
    "protosw.input",
}


def _balanced(src: str) -> bool:
    """Gross syntax sanity: braces, parens and brackets balance.

    There is no Objective-C compiler on this host, so this is the cheapest
    guard against a broken edit reaching the device build.
    """
    stripped = re.sub(r"//[^\n]*", "", src)
    stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.S)
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
    for open_ch, close_ch in (("{", "}"), ("(", ")"), ("[", "]")):
        if stripped.count(open_ch) != stripped.count(close_ch):
            return False
    return True


def parity_checks(oursword_m: Path = OURSWORD_M,
                  darksword_m: Path = DARKSWORD_M) -> List[Check]:
    checks: List[Check] = []
    ours = _read(oursword_m)
    theirs = _read(darksword_m)

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(Check(name, ok, detail))

    add("OurSword.m is structurally balanced", _balanced(ours))
    add("DarkSword.m is structurally balanced", _balanced(theirs))

    # --- 1. shared constants ---------------------------------------------
    ours_hex = _hex_literals(ours)
    theirs_hex = _hex_literals(theirs)
    for label, value in SHARED_CONSTANTS:
        add(f"constant {label} (0x{value:x}) in OurSword", value in ours_hex)
        add(f"constant {label} (0x{value:x}) in DarkSword reference", value in theirs_hex)

    for name, value in SHARED_DEFINES:
        add(f"define {name} == {value} in OurSword", _define_value(ours, name) == value)
        add(f"define {name} == {value} in DarkSword reference", _define_value(theirs, name) == value)

    for name, value in (("OOB_OFFSET", 0x100), ("OOB_SIZE", 0xf00),
                        ("OOB_PAGES_NUM", 2), ("EARLY_KRW_LENGTH", 0x20)):
        add(f"define {name} identical to reference",
            _define_value(ours, name) == _define_value(theirs, name),
            f"ours={_define_value(ours, name)} ref={_define_value(theirs, name)}")

    # --- 2. chain data flow ----------------------------------------------
    ours_find = _function_body(ours, "find_and_corrupt_socket")
    ours_corrupt = _function_body(ours, "corrupt_socket_pair")
    theirs_find = _function_body(theirs, "find_and_corrupt_socket")
    if not ours_find:
        add("OurSword defines find_and_corrupt_socket", False)
        return checks
    add("DarkSword reference defines find_and_corrupt_socket", bool(theirs_find))
    add("OurSword defines corrupt_socket_pair", bool(ours_corrupt))
    # the scan and the corruption now live in two functions
    ours_chain = ours_find + "\n" + ours_corrupt

    add("inpcb base derived from the filter marker (filter_offset - (icmp6filt + 8))",
        re.search(r"=\s*\w+\s*-\s*\(\s*\w*Icmp6filtOff\s*\+\s*0x8\s*\)",
                  ours_find) is not None)
    add("neighbour inpcb derived from list_prev - list_next",
        re.search(r"inpcbListPrevOff\)\s*-\s*inpcbListNextOff", ours_chain) is not None)
    add("neighbour inpcb derivation identical to reference",
        re.search(r"koffsetof\(inpcb, list_prev\)\)\s*-\s*koffsetof\(inpcb, list_next\)",
                  theirs_find) is not None)
    add("the scan looks for the fresh-socket marker itself (E27)",
        re.search(r"memmem\([^;]*freshIcmp6SocketMarker", ours_find) is not None)
    our_marker = _assign_value(ours, "freshIcmp6SocketMarker")
    ref_marker = _assign_value(theirs, "corrupted_filter_marker")
    add("the scan marker is the reference's own corrupted_filter_marker value (E28)",
        our_marker is not None and our_marker == ref_marker and our_marker == 0x0000ffffffffffff,
        f"ours={our_marker} reference={ref_marker}")
    add("the process name is not used as an oracle any more (E27)",
        "executableName" not in ours and "_NSGetExecutablePath" not in ours and
        "reverse_memmem" not in ours)
    add("the reference still uses the process name (documented divergence)",
        "reverse_memmem" in theirs_find)
    add("control filter repointed at neighbour + icmp6filt",
        re.search(r"=\s*neighbourPcb\s*\+\s*\w*Icmp6filtOff\s*;", ours_chain) is not None)
    add("the 8 bytes after the repointed filter are zeroed",
        re.search(r"\w*Icmp6filtOff\s*\+\s*8\)\s*=\s*0\s*;", ours_chain) is not None)
    add("the repointed filter is verified by re-reading the window",
        re.search(r"oob_write_field\s*\([^;]*neighbourPcb\s*\+\s*\w*Icmp6filtOff\s*\)",
                  ours_chain, re.S) is not None)
    add("read/write socket is the one after the control socket",
        "socketPorts[controlSocketIdx + 1]" in ours_chain)
    add("control socket is validated by the -1 marker check",
        re.search(r"marker\s*[!=]=\s*0xffffffffffffffff", ours_chain) is not None)
    add("gencnt of the found inpcb is matched against the sprayed list",
        "socketPcbIds" in ours_find and "targetInpGencnt" in ours_find)
    add("the last sprayed socket is rejected (no newer neighbour)",
        re.search(r"candidateIdx\s*\+\s*1\s*>=\s*socketPcbIds\.count", ours_find) is not None)

    # --- 2b. the neighbour probe (E27) ------------------------------------
    probe_at = ours_corrupt.find("neighbourPcb + INPCB_GENCNT_OFF")
    corrupt_at = ours_corrupt.find("neighbourPcb + inpcbIcmp6filtOff")
    add("the neighbour is probed read-only before anything is corrupted",
        probe_at != -1 and corrupt_at != -1 and probe_at < corrupt_at,
        f"probe@{probe_at} corrupt@{corrupt_at}")
    add("the probe reads the neighbour's inp_gencnt through getsockopt",
        re.search(r"getsockopt\s*\(\s*sock\s*,", ours_corrupt) is not None and
        "probeGencnt" in ours_corrupt)
    add("a rejected probe restores the original filter pointer",
        "originalFilter" in ours_corrupt and
        re.search(r"=\s*originalFilter\s*;", ours_corrupt) is not None)
    add("a rejected candidate does not stop the scan",
        "rejectedGencnts" in ours_find and
        re.search(r"\[rejectedGencnts\s+addObject", ours_find) is not None)

    # --- 3. kernel field access ------------------------------------------
    ours_read = set(_kernel_fields(ours, "early_kread64"))
    ours_write = set(_kernel_fields(ours, "early_kwrite64"))
    ref_read = set(_kernel_fields(theirs, "early_kread64"))
    ref_write = set(_kernel_fields(theirs, "early_kwrite64"))

    add("read field set identical to reference", ours_read == ref_read,
        f"ours-only={sorted(ours_read - ref_read)} ref-only={sorted(ref_read - ours_read)}")
    add("written field set identical to reference", ours_write == ref_write,
        f"ours-only={sorted(ours_write - ref_write)} ref-only={sorted(ref_write - ours_write)}")
    add("read field set is the expected one", ours_read == EXPECTED_FIELDS,
        f"diff={sorted(ours_read ^ EXPECTED_FIELDS)}")
    add("only socket.usecount and inpcb.icmp6filt are written",
        ours_write == {"socket.usecount", "inpcb.icmp6filt"},
        f"writes={sorted(ours_write)}")

    # --- 4. socket plumbing ----------------------------------------------
    ours_init = _function_body(ours, "exploit_init")
    add("control socket receives the target address (setsockopt on controlSocket)",
        re.search(r"setsockopt\s*\(\s*controlSocket\s*,", ours) is not None)
    add("read/write socket carries the data (getsockopt/setsockopt on rwSocket)",
        re.search(r"getsockopt\s*\(\s*rwSocket\s*,", ours) is not None and
        re.search(r"setsockopt\s*\(\s*rwSocket\s*,", ours) is not None)
    add("control socket pcb derived from the rw socket's list_next",
        re.search(r"controlSocketPcb\s*=\s*early_kread64\s*\(\s*rwSocketPcb\s*\+\s*koffsetof\(\s*inpcb\s*,\s*list_next\s*\)",
                  ours) is not None)
    add("kernel slide computed against kconstant(staticBase)",
        re.search(r"kernelSlide\s*=\s*kernelBase\s*-\s*kconstant\s*\(\s*staticBase\s*\)", ours) is not None)
    add("kernel base located by scanning for the Mach-O magic",
        "locate_kernel_base" in ours and "0x100000cfeedfacf" in ours)
    add("kernel base scan is arm64e-aware (typeinfo variants)",
        "0xc00000002" in ours and "0xcc0000002" in ours and "0x200000000" in ours)
    add("read/write primitives are published",
        "gPrimitives.kreadbuf" in ours and "gPrimitives.kwritebuf" in ours and
        "gSystemInfo.kernelConstant.slide" in ours)
    add("minimum safe read size published as 0x20",
        re.search(r"krwMinSafeReadSize\s*=\s*0x20", ours) is not None)

    # --- 5. the OOB window geometry --------------------------------------
    ours_read_mo = _function_body(ours, "physical_oob_read_mo")
    ours_write_mo = _function_body(ours, "physical_oob_write_mo")
    theirs_read_mo = _function_body(theirs, "physical_oob_read_mo")
    add("OOB read races pwritev/pread at the 0x3f00 boundary",
        "pwritev" in ours_read_mo and "pread" in ours_read_mo and "0x3f00" in ours_read_mo)
    add("OOB read uses the same syscall pair as the reference",
        ("pwritev" in theirs_read_mo and "pread" in theirs_read_mo))
    add("OOB write races pwrite/preadv at the 0x3f00 boundary",
        "pwrite" in ours_write_mo and "preadv" in ours_write_mo and "0x3f00" in ours_write_mo)
    add("remap uses VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE",
        "VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE" in ours and
        "VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE" in theirs)
    add("physically contiguous mapping uses PurpleGfxMem",
        "PurpleGfxMem" in ours and "PurpleGfxMem" in theirs)
    add("window is read with OOB_SIZE at OOB_OFFSET",
        re.search(r"physical_oob_read_mo\s*\(\s*\w+\s*,\s*seekingOffset\s*,\s*OOB_SIZE\s*,\s*OOB_OFFSET",
                  ours) is not None)
    add("outer scan advances the window by one page",
        re.search(r"seekingOffset\s*\+=\s*PAGE_SIZE", ours) is not None)
    add("outer scan is bounded by the mapping size",
        re.search(r"while\s*\(\s*seekingOffset\s*<=\s*searchMappingSize\s*-\s*pcSize\s*\)",
                  ours) is not None)
    add("OurSword search mapping size == 0x2000 * PAGE_SIZE",
        re.search(r"searchMappingSize\s*=\s*0x2000\s*\*\s*PAGE_SIZE", ours) is not None)
    add("reference search mapping size == 0x2000 * PAGE_SIZE (non-A18 branch)",
        re.search(r"searchMappingSize\s*=\s*isA18Device\s*\?\s*\([^)]*\)\s*:\s*\(\s*0x2000\s*\*\s*PAGE_SIZE\s*\)",
                  theirs) is not None or "0x2000 * PAGE_SIZE" in theirs)
    add("OurSword search mapping count == 0x1000 * 0x10",
        re.search(r"totalSearchMappingPagesNum\s*=\s*0x1000\s*\*\s*0x10", ours) is not None)
    add("socket spray uses ICMPv6 datagram sockets",
        re.search(r"socket\s*\(\s*AF_INET6\s*,\s*SOCK_DGRAM\s*,\s*IPPROTO_ICMPV6", ours) is not None)
    add("socket spray reads gencnt through proc_info at 0x110",
        "__proc_info" in ours and "PROC_INFO_CALL_PIDFILEPORTINFO" in ours and
        "0x110" in ours)

    # --- 6. the scan rule (E25) -----------------------------------------
    condition, loop_body = _scan_loop(ours_find)
    add("marker scan is bounded by OOB_SIZE", "OOB_SIZE" in condition, condition)
    add("marker scan is not bounded by the oracle name",
        "executableName" not in condition,
        f"condition={condition!r}" if "executableName" in condition else "")
    # the E25 bug class: the loop must not stop at the first hit
    add("the scan condition does not stop at the first hit",
        "marker !=" not in condition and "marker ==" not in condition and
        "found" not in condition,
        f"condition={condition!r}")
    add("marker scan resumes at the next occurrence of the marker",
        re.search(r"searchStartIdx\s*=\s*\w*[Mm]arker\w*\s*\+\s*1", loop_body) is not None
        or re.search(r"searchStartIdx\s*=\s*\w*[Mm]arker\w*\s*\+\s*1\s*;", loop_body) is not None)
    add("marker scan stops when no occurrence is left",
        re.search(r"if\s*\(\s*!\s*marker\s*\)\s*\{?\s*break", loop_body) is not None)
    ref_step = re.search(r"searchStartIdx\s*\+=\s*(0[xX][0-9a-fA-F]+|\d+)\s*;\s*\}\s*while\s*\(([^)]*)\)",
                         theirs_find)
    add("reference scan rule recorded (DarkSword stops at the first name hit)",
        ref_step is not None and "found" in ref_step.group(2),
        f"ref condition={ref_step.group(2).strip()!r}" if ref_step else "")
    add("the whole window is searched by the first memmem call",
        re.search(r"memmem\s*\(\s*\(\s*uint8_t\s*\*\s*\)\s*readBuffer\s*\+\s*searchStartIdx\s*,\s*OOB_SIZE\s*-\s*searchStartIdx",
                  ours_find) is not None)

    # --- 7. candidate validation and self-checks (E25) --------------------
    add("every candidate is checked against the sprayed gencnts",
        re.search(r"candidateGencnt", ours_find) is not None and
        re.search(r"socketPcbIds\[i\]\.unsignedLongLongValue\s*==\s*candidateGencnt",
                  ours_find) is not None)
    add("a candidate that is not ours is skipped, not fatal",
        re.search(r"candidateIdx\s*==\s*NSNotFound", ours_find) is not None)
    add("the candidate needs a newer neighbour to borrow",
        re.search(r"candidateIdx\s*\+\s*1\s*>=\s*socketPcbIds\.count", ours_find) is not None)
    add("an already used PCB page is skipped",
        re.search(r"targetInpGencntList\s+containsObject", ours_find) is not None)
    add("the list neighbour is verified to be our rw socket",
        re.search(r"early_kread64\s*\(\s*rwSocketPcb\s*\+\s*INPCB_GENCNT_OFF\s*\)", ours) is not None and
        re.search(r"neighbourGencnt\s*!=\s*rwSocketGencnt", ours) is not None)
    add("the derived control pcb is verified against the found inpcb",
        re.search(r"early_kread64\s*\(\s*controlSocketPcb\s*\+\s*INPCB_GENCNT_OFF\s*\)", ours) is not None and
        re.search(r"derivedGencnt\s*!=\s*controlSocketGencnt", ours) is not None)
    add("a failed verification aborts instead of corrupting memory",
        re.search(r"ours_fail\s*\(\s*1\s*\)", ours) is not None)

    # the offline model must mirror the same rules
    emu_src = _read(REPO_ROOT / "tools" / "oursword_emu.py")
    add("the emulator skips foreign candidates too",
        "candidate_gencnt" in emu_src and "search_start_idx = found + 1" in emu_src)
    add("the emulator verifies the list neighbour",
        "list neighbour is not our rw socket" in emu_src)
    add("the emulator models a foreign oracle in the heap",
        "_plant_foreign_oracle" in emu_src)
    add("the emulator models the read-only neighbour probe",
        "neighbour + OFF_INPCB_GENCNT" in emu_src and "_oob_write_until" in emu_src)
    chain_src = emu_src.split("class Chain")[1] if "class Chain" in emu_src else ""
    scan_src = chain_src.split("def find_and_corrupt_socket")[1][:4000] \
        if "def find_and_corrupt_socket" in chain_src else ""
    add("the emulator scans for the marker, not for the process name",
        "executable_name" not in scan_src)

    return checks


def build_report(checks: Sequence[Check]) -> str:
    lines = ["OurSword <-> DarkSword differential parity report (static, nothing executed)"]
    lines.append("=" * 72)
    passed = 0
    for c in checks:
        if c.ok:
            passed += 1
        line = f"[{'PASS' if c.ok else 'FAIL'}] {c.name}"
        if c.detail:
            line += f"  ({c.detail})"
        lines.append(line)
    lines.append("=" * 72)
    lines.append(f"{passed}/{len(checks)} checks passed")
    lines.append("RESULT: " + ("IN PARITY" if passed == len(checks) else "DIVERGENT"))
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    checks = parity_checks()
    print(build_report(checks))
    return 0 if all(c.ok for c in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
