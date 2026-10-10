# Blockers

## B0 - OurSword (own exploit) is unverified

Severity: **critical for any "works" claim** (addressed only at the selection
level).

`Application/Dopamine/Exploits/OurSword` now registers a Kernel exploit for
`18.7.2-18.7.8` (A12/A13), so `-[DOExploitManager availableExploitsForType:
EXPLOIT_TYPE_KERNEL]` is no longer empty on the target and `isSupported` becomes
`YES`. **This reflects registration only.** The implementation is an original
reimplementation of the public physical-OOB -> inpcb `icmp6filt` corruption
primitive and has **not** been built, run, or validated against 22H352. Two
offsets are not available via `koffsetof` (`info.h`'s `kernelStruct` iterator has
no `inpcb.inp_gencnt`) and are pinned byte-for-byte to the shipped references
rather than guessed: `inpcb.inp_gencnt` (`0x78`, matching
`ClearSword/exploit/socket.c` and `DarkSword.m`) and `proc_info` socket-info
`inp_gencnt` (`0x110`, matching both). Static conformance (constants,
`koffsetof` fields, reference parity, Info.plist) is enforced by
`tools/verify_oursword.py` / `tests/test_verify_oursword.py` (44 checks passing);
this is NOT a working claim. See `Exploits/OurSword/README.md`. Until B1's
validation steps pass, no working claim can be made.

## B1 - No *upstream* kernel exploit for iOS 18.7.8 (22H352) on A12

Severity: **critical** (hard gate) — now worked around by our own B0 module at
the selection level, but still unvalidated on-device.

`-[DOExploitManager availableExploitsForType:EXPLOIT_TYPE_KERNEL]` is empty on
the target, because every authored kernel exploit's range ends at or before
18.7.1 (ClearSword/DarkSword) or targets much older iOS:

- ClearSword / DarkSword: `15.0-18.7.1` and `26.0-26.0.1`
- kfd (landa/physpuppet/smith): up to 16.6.1
- weightBufs: 15.2-15.5; multicast_bytecopy: 15.0-15.1.1

Consequently `-[DOEnvironmentManager isSupported]` returns `NO`
(`DOEnvironmentManager.m:778`), the app disables the jailbreak button and shows
`Unsupported` (`DOMainViewController.m:149`, `:183`).

Reproduce: `python tools/inspect_firmware.py --version 18.7.8 --build 22H352`.

### Possible directions (NOT yet validated)

1. **Check whether the DarkSword primitive still works on 22H352.** DarkSword was
   created before 18.7.8 (per author chronology) and the surfaced 18.7.8 security
   notes do not list a matching kernel fix. Requires the 22H352 kernelcache to
   diff kernel structures/offsets against the 18.7.1 baseline. **UNCONFIRMED.**
2. **Extend XPF / libjailbreak for the 22H352 kernel** so `gatherSystemInformation`
   and `buildPhysRWPrimitive` succeed. This means new hardcoded/dynamic offsets
   and new kernelcache patchfinding, and is a large, offset-heavy task.
3. **Do not** merely widen the *upstream* `DPSupportedRanges` to include 18.7.8.
   That would make the UI claim support while the exploit, offsets, and physrw
   primitive are still unverified, violating the "no fake success" rule.
   (OurSword is a separate, clearly-labelled module, not a widened upstream range.)

## B2 - PPL offset freshness for momentarius on 22H352

Severity: **high**.

`momentarius` (PPL, A12/A13) advertises `15.0-26.0.1`, so the selector accepts
it on 18.7.8. However it drives SPTM/PPL writes through build-specific
structures and hardcoded graphics physical addresses. Its range is broad, but
nothing proves the A12 PPL offsets used are correct for build 22H352.
`UNCONFIRMED` without the kernelcache.

## B3 - Cannot build the iOS app on this host

Severity: **high** for producing a `.ipa`; does not block analysis.

The build is macOS + Xcode + THEOS + Procursus only
(`.github/workflows/main.yml`). This host is Windows with no `git`, `make`,
`clang`, `ldid`, or `xcodebuild` (see `tools/check_environment.py`). Any
"built app" claim from this host would be false.

## B4 - Cannot pin submodule revisions

Severity: **medium** for reproducibility.

The tree has no `.git` and `git` is not installed, so the exact ChOma/XPF/kfd/
opainject/litehook commits cannot be resolved from this checkout. Sources are
readable but their pinned upstream revisions are `UNCONFIRMED`.

## B5 - No target device or kernelcache in scope

Severity: **medium**.

The task forbids modifying hardware and no iPhone/IPSW is provided here, so no
`DEVICE-VERIFIED` or kernelcache-level claim can be made. All current results are
`SOURCE-VERIFIED` or `EXTERNAL-VERIFIED` only.

## Recommended next actions

1. Obtain the 18.7.8 (22H352) kernelcache and the 18.7.1 (22H31) kernelcache;
   extract the Darwin version and diff kernel structure offsets to assess B1/B2
   and to confirm the two OurSword pinned offsets (`0x78`/`0x110`) hold on
   22H352 (B0).
2. Add `Exploits/OurSword` to `Application/Dopamine.xcodeproj`, build on macOS/
   Xcode, then run on an owned A12/A13 device and watch for panics (B0).
3. If a kernel primitive is viable, extend XPF offsets for 22H352.
4. Only after BUILD/DEVICE verification, consider treating the support data as real.
