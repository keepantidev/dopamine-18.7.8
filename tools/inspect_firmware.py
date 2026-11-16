#!/usr/bin/env python3
"""
inspect_firmware.py - read-only Dopamine exploit-compatibility inspector.

This tool does NOT exploit, patch, or modify anything. It reads the exploit
Info.plist files that ship inside the Dopamine app and re-implements the exact
device/firmware gating performed by the app at runtime, so that a target
configuration can be classified as supported or unsupported *before* anything
is run on a device.

Rule sources (upstream, SOURCE-VERIFIED):
  Application/Dopamine/Jailbreak/DOExploit.m
      -[DOExploit isSupported]        (version range / device / build rules)
  Application/Dopamine/Jailbreak/DOExploitManager.m
      availableExploitsForType:, preferred* (priority selection)
  Application/Dopamine/Jailbreak/DOEnvironmentManager.m
      -[DOEnvironmentManager isSupported] / isPACBypassRequired /
      isPPLBypassRequired / versionSupportString
  Application/Dopamine/Exploits/*/Info.plist
      The authored support data consumed above.

The logic here is a faithful translation; it is verified against known cases in
tests/test_inspect_firmware.py.
"""

from __future__ import annotations

import argparse
import plistlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# CPU family name as reported by DOExploit.m isSupported (hw.cpufamily -> string)
CPU_FAMILY_TO_NAME = {
    "A8": "A8",
    "A9": "A9",
    "A10": "A10",
    "A11": "A11",
    "A12": "A12",
    "A13": "A13",
    "A14": "A14",
    "A15": "A15",
    "A16": "A16",
    "A17": "A17",
}

EXPLOIT_TYPES = ("Kernel", "PAC", "PPL")


def compare_versions(a: str, b: str) -> int:
    """Approximate NSString -compare:options:NSNumericSearch for dotted versions.

    Returns -1 if a < b, 0 if equal, 1 if a > b. Each dot-separated component is
    compared numerically; a longer version with an equal prefix sorts higher
    (e.g. "18.7.1" < "18.7.8", "26.0" < "26.0.1").
    """
    ta = [int(tok) if tok.isdigit() else tok for tok in a.split(".")]
    tb = [int(tok) if tok.isdigit() else tok for tok in b.split(".")]
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        sx, sy = str(x), str(y)
        return -1 if sx < sy else 1
    if len(ta) == len(tb):
        return 0
    return -1 if len(ta) < len(tb) else 1


@dataclass
class Exploit:
    identifier: str
    name: str
    flavor: str
    type: str
    priority: int
    requirements: List[str]
    flavor_info: dict
    supported: bool = False
    reasons: List[str] = field(default_factory=list)

    @property
    def display(self) -> str:
        if self.flavor and self.flavor != "default":
            return f"{self.name} [{self.flavor}]"
        return self.name


def _device_matches(device: str, this_device: str, this_cpu: str, is_arm64e: bool) -> bool:
    return (
        (device == "arm64e" and is_arm64e)
        or (device == "arm64" and not is_arm64e)
        or device == this_device
        or device == this_cpu
    )


def evaluate_exploit(
    exploit_info: dict,
    flavor_name: str,
    flavor_info: dict,
    *,
    version: str,
    build: str,
    machine: str,
    cpu: str,
    is_arm64e: bool,
    framework_name: str = "",
) -> Exploit:
    """Faithful port of -[DOExploit isSupported] for one flavor."""
    type_string = exploit_info.get("DPExploitType")
    identifier = exploit_info.get("CFBundleIdentifier") or framework_name or flavor_name
    name = exploit_info.get("CFBundleDisplayName") or framework_name or identifier
    if flavor_name and flavor_name != "default":
        identifier = f"{identifier}.{flavor_name}"
        name = f"{name}, {flavor_name}"

    exploit = Exploit(
        identifier=identifier,
        name=name,
        flavor=flavor_name,
        type=type_string,
        priority=int(flavor_info.get("DPFlavorPriority", 0)),
        requirements=list(exploit_info.get("DPExploitRequirements", []) or []),
        flavor_info=flavor_info,
    )

    # --- version ranges ---
    supported = False
    matched_range = None
    for rng in flavor_info.get("DPSupportedRanges", []) or []:
        start = rng.get("Start")
        end = rng.get("End")
        if start is None or end is None:
            continue
        s = compare_versions(version, start)
        e = compare_versions(version, end)
        if e <= 0 and s >= 0:
            supported = True
            matched_range = (start, end)
            break
    if matched_range:
        exploit.reasons.append(f"version {version} within {matched_range[0]}..{matched_range[1]}")
    else:
        exploit.reasons.append(f"version {version} outside all DPSupportedRanges")

    # --- supported devices ---
    if supported:
        supported_devices = flavor_info.get("DPSupportedDevices")
        if supported_devices:
            found = any(d == machine or d == cpu for d in supported_devices)
            if not found:
                supported = False
                exploit.reasons.append(
                    f"device cpu={cpu!r} machine={machine!r} not in DPSupportedDevices {supported_devices}"
                )
            else:
                exploit.reasons.append(f"device cpu={cpu!r} in DPSupportedDevices")

    # --- exclude / include build toggles ---
    sets = flavor_info.get("DPSupportExclude") if supported else flavor_info.get("DPSupportInclude")
    if sets:
        for s in sets:
            devices_set = s.get("Devices")
            if devices_set:
                affects = any(
                    _device_matches(d, machine, cpu, is_arm64e) for d in devices_set
                )
            else:
                affects = True
            if not affects:
                continue
            builds = s.get("Builds")
            if builds:
                if build in builds:
                    supported = not supported
                    exploit.reasons.append(
                        f"build {build} matched {'exclude' if supported else 'include'} set -> toggled"
                    )
                else:
                    exploit.reasons.append(f"build {build} did not match include/exclude build set")
            else:
                supported = not supported
                exploit.reasons.append("include/exclude set without Builds -> toggled")
            break

    exploit.supported = supported
    return exploit


def load_exploits(exploits_dir: Path, **ctx) -> List[Exploit]:
    exploits: List[Exploit] = []
    for info_path in sorted(exploits_dir.glob("*/Info.plist")):
        with info_path.open("rb") as fh:
            info = plistlib.load(fh)
        if not info.get("DPExploitType"):
            continue
        framework_name = info_path.parent.name
        for flavor_name, flavor_info in (info.get("DPExploitFlavors") or {}).items():
            exploits.append(
                evaluate_exploit(info, flavor_name, flavor_info,
                                 framework_name=framework_name, **ctx)
            )
    return exploits


def available(exploits: List[Exploit], type_: str) -> List[Exploit]:
    return [e for e in exploits if e.type == type_ and e.supported]


def preferred(exploits: List[Exploit], type_: str) -> Optional[Exploit]:
    avail = available(exploits, type_)
    if not avail:
        return None
    return max(avail, key=lambda e: e.priority)


def is_pac_bypass_required(is_arm64e: bool, version: str) -> bool:
    # DOEnvironmentManager.isPACBypassRequired
    if not is_arm64e:
        return False
    # @available(iOS 15.2, *) -> NO
    return compare_versions(version, "15.2") < 0


def is_ppl_bypass_required(is_arm64e: bool) -> bool:
    return is_arm64e


def environment_is_supported(exploits: List[Exploit], is_arm64e: bool, version: str) -> bool:
    # DOEnvironmentManager.isSupported
    if available(exploits, "Kernel"):
        if (not is_pac_bypass_required(is_arm64e, version)) or available(exploits, "PAC"):
            if (not is_ppl_bypass_required(is_arm64e)) or available(exploits, "PPL"):
                return True
    return False


def version_support_string(is_arm64e: bool, cpu: str) -> str:
    if is_arm64e:
        if cpu in ("A12", "A13"):
            return "iOS 15.0 - 18.7.1, 18.7.8, 26.0 - 26.0.1 (A12/A13, PPL)"
        return "iOS 15.0 - 17.3.1 (PPL) / iOS 17.0 - 17.3.1 (SPTM)"
    return "iOS 15.0 - 18.7.1, 18.7.8 (arm64)"


def build_report(exploits_dir: Path, ctx: dict) -> str:
    exploits = load_exploits(exploits_dir, **ctx)
    lines: List[str] = []
    lines.append("Dopamine exploit-compatibility report (read-only, no exploit executed)")
    lines.append("=" * 72)
    lines.append(f"exploits dir : {exploits_dir}")
    lines.append(f"device       : {ctx['machine']}  cpu={ctx['cpu']}  arm64e={ctx['is_arm64e']}")
    lines.append(f"firmware     : iOS {ctx['version']} (build {ctx['build']})")
    lines.append(f"versionSupportString would read: {version_support_string(ctx['is_arm64e'], ctx['cpu'])}")
    lines.append("")

    for t in EXPLOIT_TYPES:
        avail = available(exploits, t)
        pref = preferred(exploits, t)
        lines.append(f"[{t}] available={len(avail)}" + (f"  preferred={pref.display} (prio {pref.priority})" if pref else ""))
        for e in exploits:
            if e.type != t:
                continue
            mark = "SUPPORTED" if e.supported else "unsupported"
            lines.append(f"    - {e.display:<28} {mark:<11} prio={e.priority}")
            lines.append(f"        {'; '.join(e.reasons)}")
        lines.append("")

    pac_req = is_pac_bypass_required(ctx["is_arm64e"], ctx["version"])
    ppl_req = is_ppl_bypass_required(ctx["is_arm64e"])
    lines.append("Requirements")
    lines.append("-" * 72)
    lines.append(f"PAC bypass required : {pac_req}")
    lines.append(f"PPL bypass required : {ppl_req}")
    lines.append("")

    supported = environment_is_supported(exploits, ctx["is_arm64e"], ctx["version"])
    lines.append("=" * 72)
    if supported:
        lines.append("RESULT: isSupported = YES (app jailbreak button would be enabled)")
    else:
        lines.append("RESULT: isSupported = NO (app would show 'Unsupported')")
        missing = []
        if not available(exploits, "Kernel"):
            missing.append("Kernel exploit")
        if pac_req and not available(exploits, "PAC"):
            missing.append("PAC bypass")
        if ppl_req and not available(exploits, "PPL"):
            missing.append("PPL bypass")
        if missing:
            lines.append("Missing: " + ", ".join(missing))
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exploits-dir", type=Path,
                        default=Path(__file__).resolve().parent.parent /
                        "Application" / "Dopamine" / "Exploits",
                        help="path to Application/Dopamine/Exploits")
    parser.add_argument("--version", default="18.7.8")
    parser.add_argument("--build", default="22H352")
    parser.add_argument("--machine", default="iPhone11,2", help="uname machine (e.g. iPhone11,2 = iPhone XS)")
    parser.add_argument("--cpu", default="A12", choices=sorted(CPU_FAMILY_TO_NAME))
    parser.add_argument("--arm64e", dest="is_arm64e", action="store_true", default=True)
    parser.add_argument("--no-arm64e", dest="is_arm64e", action="store_false")
    args = parser.parse_args(argv)

    if not args.exploits_dir.is_dir():
        print(f"error: exploits dir not found: {args.exploits_dir}", file=sys.stderr)
        return 2

    ctx = dict(
        version=args.version,
        build=args.build,
        machine=args.machine,
        cpu=args.cpu,
        is_arm64e=args.is_arm64e,
    )
    print(build_report(args.exploits_dir, ctx))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
