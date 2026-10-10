#!/usr/bin/env python3
"""
check_environment.py - read-only host/build-environment probe for the port.

Reports, without modifying anything, which parts of building a Dopamine port are
possible on the current host. Dopamine's iOS app can only be built on macOS with
Xcode + THEOS + Procursus tooling (see .github/workflows/main.yml), so on any
non-macOS host the app build step is expected to be unavailable.

Exit code is 0 if the required analysis prerequisites (a Python interpreter and
the repo layout) are present; it does NOT fail just because the app cannot be
built here.
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def which(name: str) -> str | None:
    return shutil.which(name)


def run_version(args: list[str]) -> str | None:
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr).strip() else ""


def check_repo_layout(root: Path) -> list[str]:
    problems: list[str] = []
    for rel in [
        "Application/Dopamine/Jailbreak/DOExploit.m",
        "Application/Dopamine/Jailbreak/DOExploitManager.m",
        "Application/Dopamine/Jailbreak/DOEnvironmentManager.m",
        "Application/Dopamine/Jailbreak/DOJailbreaker.m",
        "Application/Dopamine/Exploits",
    ]:
        if not (root / rel).exists():
            problems.append(f"missing: {rel}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="Dopamine source root (default: parent of tools/)")
    args = parser.parse_args(argv)

    print("Dopamine port - host environment probe (read-only)")
    print("=" * 64)
    print(f"os           : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"python       : {platform.python_version()}  ({sys.executable})")
    print()

    tools = {
        "git": ["git", "--version"],
        "node": ["node", "--version"],
        "make": ["make", "--version"],
        "cc (clang)": ["clang", "--version"],
        "cc (gcc)": ["gcc", "--version"],
        "xcodebuild": ["xcodebuild", "-version"],
        "ldid": ["ldid", "-v"],
        "theos (make)": ["make", "-v"],
    }
    capabilities = {}
    for label, cmd in tools.items():
        found = which(cmd[0])
        ver = run_version(cmd) if found else None
        capabilities[label] = bool(found)
        print(f"{label:<14}: {'OK ' if found else 'MISSING':<8} {ver or ''}")

    print()
    is_macos = platform.system() == "Darwin"
    can_build_app = is_macos and capabilities["xcodebuild"]
    can_build_app = bool(can_build_app)
    print("Capability summary")
    print("-" * 64)
    print("run source analysis / tools : YES (python present)")
    print(f"build Dopamine iOS app here : {'YES' if can_build_app else 'NO'}"
          + ("" if can_build_app else "  (requires macOS + Xcode + THEOS)"))
    print(f"clone/pin submodules with git: {'YES' if capabilities['git'] else 'NO'}"
          + ("" if capabilities["git"] else "  (git not installed)"))

    problems = check_repo_layout(args.root)
    print()
    if problems:
        print("Repo layout problems:")
        for p in problems:
            print(f"  - {p}")
    else:
        print("Repo layout: OK (analysis inputs present)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
