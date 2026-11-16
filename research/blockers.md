# Blockers

## B0 - OurSword (own exploit) is unverified

Severity: **critical for any "works" claim** (addressed only at the selection
level).

`Application/Dopamine/Exploits/OurSword` now registers a Kernel exploit for
`18.7.8` (A12/A13), so `-[DOExploitManager availableExploitsForType:
EXPLOIT_TYPE_KERNEL]` is no longer empty on the target and `isSupported` becomes
`YES`. **This reflects registration only.** The implementation is an original
reimplementation of the public physical-OOB -> inpcb `icmp6filt` corruption
primitive and has **not** been built, run, or validated against 22H352. Two
offsets are not available via `koffsetof` (`info.h`'s `kernelStruct` iterator has
no `inpcb.inp_gencnt`) and are pinned byte-for-byte to the shipped references
rather than guessed: `inpcb.inp_gencnt` (`0x78`, matching
`ClearSword/exploit/socket.c` and `DarkSword.m`) and `proc_info` socket-info
`inp_gencnt` (`0x110`, matching both). Both pins were re-checked against the
22H352 binary in E14 and still hold. Static conformance (constants,
`koffsetof` fields, reference parity, Info.plist) is enforced by
`tools/verify_oursword.py` / `tests/test_verify_oursword.py`;
this is NOT a working claim. See `Exploits/OurSword/README.md`. Until B1's
validation steps pass, no working claim can be made.

## B1 - No *upstream* kernel exploit for iOS 18.7.8 (22H352) on A12

Severity: **critical** (hard gate) - the ranges now cover the target, but the
exploit itself is still unvalidated on-device.

`-[DOExploitManager availableExploitsForType:EXPLOIT_TYPE_KERNEL]` was empty on
the target, because every authored kernel exploit's range ended at or before
18.7.1 (ClearSword/DarkSword) or targeted much older iOS:

- ClearSword / DarkSword: `15.0-18.7.1` and `26.0-26.0.1`
- kfd (landa/physpuppet/smith): up to 16.6.1
- weightBufs: 15.2-15.5; multicast_bytecopy: 15.0-15.1.1

This port adds one range, `18.7.8`, to ClearSword/DarkSword and registers
OurSword for `18.7.8` only. The 18.7.2-18.7.7 window stays unclaimed on purpose:
that is where the community reports A12 DarkSword being broken, and it was never
verified here.

What is now **BINARY-VERIFIED** on 22H352 (experiment-log E14):

- the kernel carries the same Darwin/XNU build as 18.7.1
  (`Darwin Kernel Version 24.6.0`, `xnu-11417.140.69`), so every struct layout the
  exploit depends on is identical by construction;
- the XNU translation units the technique touches are byte-identical between
  18.7.6, 18.7.7 and 18.7.8 (`uipc_socket.c` 27/27, `in_pcb.c` 12/12,
  `icmp6.c` 10/10, `ip6_output.c` 16/16, `ip_input.c` 12/12, `ip6_input.c` 10/10);
- `socket.so_usecount`=0x254, `inpcb.icmp6filt`=0x148, `inpcb.inp6_cksum`=0x150,
  `kinfo_inpcb.ki_inpcb`=0x98 and `inpcb.inp_gencnt`=0x78 are all still the values
  the shipped ClearSword/DarkSword code expects.

What is now **EXECUTION-VERIFIED** on 22H352 (experiment-log E15): the kernel's
own `icmp6_ctloutput` bytes were executed by an emulator
(`tools/exploit_dryrun.py`) against a synthetic socket whose `inp_icmp6filt`
pointer is redirected - the exact primitive the exploit builds. All seven cases
pass on the 18.7.8 XS kernelcache (the user's own device class) and on
18.7.8 A13, 18.7.1, 18.7.6, 18.7.6/22H340 and 18.7.10: 32-byte GET/SET copy,
EINVAL for a NULL filter, EMSGSIZE for a wrong length, the RFC 3542 zero-length
clear, the 32-byte clamp, and the `kernproc` memcpy route. The two hardcoded
offsets are identified by instruction, not by assumption:
`inp->inp_gencnt` is written at `inpcb`+0x78
(`0xfffffff00818098c`) and reaches the `proc_info` payload at +0x110 via
`fill_socketinfo` (`0xfffffff00838dee8` -> `0xfffffff00838deec`).

What is still **unresolved**: the mitigation that broke A12 DarkSword is not in
those XNU paths, so it must live in kexts (IOSurface / IOMobileFramebuffer), in
the PPL configuration, or outside the kernel image. 18.7.10 was checked and is
*not* equivalent to 18.7.8 (`in_pcb.c` 5/12, `ip_input.c` 3/12), so it is not
claimed either.

**E16 closes the kext half of that question.** Every local kernelcache is now
attributed by CRC32 against Apple's own IPSW central directory (E16.1), and the
kext side was compared function-by-function between XS 18.7.1 (known-good) and
XS 18.7.8 (target): only 3 of 224 fileset members changed at all
(`com.apple.IOSurface`, `com.apple.IOMobileGraphicsFamily`,
`com.apple.AGXG11P`), their only functional delta is a global-variable page
shift (`adrp` page), and the IOSurface getter offsets are identical 25/25 - the
`memoryDescriptor` = 0x30 layout still holds. 221 of 224 kexts are byte-equal
to the build that works.

Consequence: **the mitigation is not inside the kernelcache at all** - neither in
the XNU translation units (E14) nor in the kexts (E16.3). What is left is
outside the image: GPU firmware / boot images, the IOSurface *physical* mapping
behaviour the exploit's first half depends on, the exploit's own device-state
assumptions, or a failure mode that is not a kernel change at all (mapping size,
entitlement, PPL path). The community's "A12 DarkSword broken in 18.7.2-18.7.7"
report cannot be attributed to a kernel-side change, and the first diagnostic
run on the device is the test that settles it.

Reproduce: `python tools/inspect_firmware.py --version 18.7.8 --build 22H352`.

### Possible directions (NOT yet validated)

1. **Diff the remaining XNU TUs** (`vm_map.c`, `memory_object.c`, `vnode.c`,
   kalloc) between 18.7.1 and 18.7.8 - the only kernel-side paths the technique
   touches that have not been compared yet. If they are byte-identical too, the
   search leaves the kernelcache entirely.
2. **Compare boot images / GPU firmware** between 18.7.1 (works) and 18.7.6
   (reported broken) instead of the kernelcache.
3. **Extend XPF / libjailbreak for the 22H352 kernel** so `gatherSystemInformation`
   and `buildPhysRWPrimitive` succeed. This means new hardcoded/dynamic offsets
   and new kernelcache patchfinding, and is a large, offset-heavy task.
4. **Do not** widen the *upstream* `DPSupportedRanges` beyond what is verified.
   The 18.7.8 entry is backed by the binary evidence above; anything wider would
   be an unverified claim.

## B2 - PPL offset freshness for momentarius on 22H352

Severity: **high**.

`momentarius` (PPL, A12/A13) advertises `15.0-26.0.1`, so the selector accepts
it on 18.7.8. It drives SPTM/PPL writes through build-specific structures and
hardcoded graphics physical addresses. Its kernel-side dependencies
(`proc.fd`=0xD0, `filedesc.ofiles_start`=0x28, `fileproc.glob`=0x10,
`fileglob.data`=0x38, `task.map`=0x28, `pmap.tte`=0x0, `pmap.ttep`=0x8,
`vm_map` min/max VA at 0x20/0x28) are all selected by Darwin version, and
22H352 carries the same `Darwin 24.6.0` / `xnu-11417.140.69` as the 18.7.1 build
where it was known to work, so those offsets still hold.

What is **not** verified is the graphics half: the physical BAR `0x206050000`,
the `"uuid"` patchfinder inside the GPU text, the `mrs x8/x29, SCTLR_EL1` hook and
the `IO_MAP_INNER_WRITEBACK` IOSurface mapping. The kext *code* is now cleared
(E16.3: IOSurface / IOMobileGraphicsFamily / AGXG11P are function-identical to
18.7.1), but the patchfinder target lives in the **GPU's physical memory**, which
is not in the kernelcache - `com.apple.AGXG11P` contains zero `"uuid"` hits, so
this half cannot be closed off-device. `UNCONFIRMED` without the device.

## B3 - Cannot build the iOS app locally on this host

Severity: **medium** for producing a `.ipa`; does not block analysis.

The build is macOS + Xcode + THEOS + Procursus only (`.github/workflows/main.yml`).
This host is Windows with no `make`, `clang`, `ldid`, or `xcodebuild` (see
`tools/check_environment.py`), so any "built app" claim from this host would be
false. The build is therefore done by the CI workflow `Build IPA`
(`.github/workflows/build-ipa.yml`, `workflow_dispatch`, `macos-latest`), which
produces the `Dopamine-ipa` artifact from the pushed branch.

## B4 - Cannot pin submodule revisions

Severity: **medium** for reproducibility.

The tree has no `.git` and `git` is not installed, so the exact ChOma/XPF/kfd/
opainject/litehook commits cannot be resolved from this checkout. Sources are
readable but their pinned upstream revisions are `UNCONFIRMED`.

## B5 - No device test

Severity: **medium**.

The task forbids modifying hardware, so no `DEVICE-VERIFIED` claim can be made.
Kernelcaches for 18.7.1/18.7.6/18.7.7/18.7.8/18.7.10 (XR and XS) have been
obtained and provenance-checked (E16.1), so the XNU half of B1/B2 is
binary-verified; the `setsockopt`/`getsockopt` half is now execution-verified in
an emulator on all nine builds (E16.2); the kext half is binary-verified (E16.3).
What remains unverified is the physical-OOB acquisition half, the GPU-resident
patchfinder, and any actual execution on hardware.

## Recommended next actions

1. Build the `.ipa` through `Build IPA` (macOS runner) and run the **diagnostic**
   variant on an owned A12/A13 device: it stops right after root, before any
   bootstrap write, so it proves the physical-OOB half without touching the
   device's writable volume (B0/B5).
2. Diff the remaining XNU TUs (`vm_map.c`, `memory_object.c`, `vnode.c`) and, if
   they are clean, the boot images / GPU firmware - to finish the mitigation
   hunt that left the kernelcache in E16.4.
3. Add `Exploits/OurSword` to `Application/Dopamine.xcodeproj`, build on macOS/
   Xcode, then run on an owned A12/A13 device and watch for panics (B0).
4. If a kernel primitive is viable, extend XPF offsets for 22H352.
5. Only after BUILD/DEVICE verification, consider treating the support data as real.
