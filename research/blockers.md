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

**What E23 added (2026-11-16).**  The chain has now been run end to end
against an offline model of the device (`tools/oursword_emu.py`), stage by
stage, and it passes on the **real 18.7.8 XS header** and on 18.7.1: the
physical window -> `inpcb` -> `icmp6filt` corruption, the 32-byte kernel
read/write, `leak_sockets_forever`, the kernel base, and the 18.7.2+ PAC check
all behave as the exploit expects.  The list geometry the exploit relies on
(`le_prev - 0x20` = the newer neighbour) was *proved* against XNU's
`LIST_INSERT_HEAD`, and the harness is shown to fail on four injected faults.

This narrows B0 from "the chain is a sketch" to "the chain is **internally
consistent and offset-correct on the real image**, but its physical-OOB
premise is unverified":

1. the physical-OOB acquisition (the IOSurface page must come back to the
   kernel heap while the copy is in flight) - a device property.

(E27 removed the second premise - the oracle - entirely; see below.)

Neither can be settled offline.  Until the device run passes, B0 remains
**critical for any "works" claim**.

**What E29 added (2026-11-17).**  The pinned `proc_info` socket-info offset
`0x110` is no longer a header belief: it is now **measured out of the kernel
code**, in every local kernelcache - `sizeof(struct socket_fdinfo)` = 0x318,
the gencnt read from `inpcb+0x78` and written to `socket_info+0xf8`, hence
**buffer+0x110**, byte-identical between 18.7.1 and 18.7.8 (E29.3).  The
translation units behind that path carry no `__FILE__` anchor, so no earlier
experiment could reach them at all.  This closes a *hole in the evidence*, not
in the exploit: the offset the module hardcodes is the one the target build
produces.

**What E24 added (2026-11-16).**  The branch of the hypothesis that put the
break "outside the kernelcache - in the AGX GPU firmware or the device tree"
is now **ruled out by byte comparison** between the build the community reports
as working (18.7.1) and the target (18.7.8):

- **AGX firmware** (`armfw_g11p.im4p`): identical Mach-O layout, **27 changed
  bytes in `__TEXT` (the build date and two 16-byte UUIDs), 0 in `__DATA`** -
  no instruction changed;
- **AOP firmware** (`aopfw-iphone11aop.RELEASE.im4p`): **71 changed bytes**, all
  of them build stamps and the build UUID;
- **device tree** (`DeviceTree.d321ap.im4p`, XS): **3 changed properties** - the
  baseband `imeisv` character and two build stamps.  Every GPU/AGX/IOMMU
  property, every `MemoryMapReserved-*` region and every `reg` mapping is
  identical, so the physical memory map the out-of-bounds window relies on is
  the same on both builds.

`momentarius`'s A12 patchfinder is pattern based, and the patterns
(`"uuid"`, `mrs x8, SCTLR_EL1` at `__TEXT+0x53ad`) sit at the same offsets in
both firmware builds, so the PPL stage is unaffected.

Of the four places the break could hide (kernelcache, AGX, AOP, device tree),
three are now provably unchanged; the kernelcache was already swept TU by TU
in E17, which leaves the **runtime physical heap** as the only unexplored
place - and that is a device property.  The device run is the next step, not
more offline work.

**What E25 added (2026-11-16).**  The emulator models the *technique*, not
the code in `OurSword.m`, so a logic bug inside the module was invisible to
it.  A differential static checker against the shipped, device-validated
reference (`tools/oursword_parity.py`, 89 checks, wired into
`tools/verify_oursword.py`) compared the two and found **three defects**,
all now fixed and re-checked:

1. the marker scan's loop condition was the inverse of the reference's, so a
   name occurrence without a backing marker ended the scan of the window;
   the scan now continues with the *next* occurrence, exactly as the
   emulator does;
2. one foreign inpcb in the window (the kernel heap is shared) aborted the
   whole attempt; a candidate that is not ours is now *skipped* and the scan
   continues;
3. the primitive was never checked against its own target: if the newer list
   neighbour belonged to another process, the 32-byte read/write would have
   moved data in that process' filter buffer.  Two read-only self-checks
   (the neighbour's gencnt and the derived control inpcb's gencnt) now abort
   the chain *before* anything irreversible is written.

The emulator was extended to mirror the new rules (a foreign oracle in the
heap is skipped, a foreign neighbour aborts the chain) and passes 10/10
stages.  This is still a **code** audit: it does not move B0.  The physical
-OOB acquisition and the oracle's provenance remain the two unverified
premises, and only the device run can settle them.

**What E26 added (2026-11-16).**  Every offset the module asks libjailbreak
for at runtime is now **proven against the real 22H352 image**, not asserted:
`tools/verify_runtime_offsets.py` reads libjailbreak's own table out of
`BaseBin/libjailbreak/src/info.c` and proves each value from the kernelcache
itself - the `kalloc_type_view` of `struct inpcb` is located through the
kernelcache's own pointer encoding (`{u32 offset from __TEXT, u32 tag}`), its
`+0x10` slot holds the zone-name pointer (`kt_zv_zv_name = 0x10`), the code
that stores it (`in_pcbinfo_init`) proves `inpcbinfo.ipi_zone = 0x68`, and
seven further offsets are read out of the kernel's own instructions
(`inpcb.pcbinfo` `0x38`, `inpcb.socket` `0x40`, `socket.so_usecount` `0x254`,
`inpcb.list_next` `0x20`, `inpcb.list_prev` `0x28`, `inpcb.inp_gencnt` `0x78`,
`inpcbinfo.ipi_gencnt` `0x58`) - plus the field the exploit actually
corrupts, `inpcb.icmp6filt` `0x148`, read out of the kernel's own
`icmp6_ctloutput()` (`ldr x8, [x0, #0x18]` = `so->so_pcb`, then
`ldr x8, [x8, #0x148]`).

Two by-products: `sizeof(struct inpcb)` is **888** in Apple's internal build,
and the kernel-base walk's premise holds - the zone-name string
`"site.struct inpcb"` is at `0xfffffff00707d189`, inside the image and 496 KB
above the Mach-O header at `0xfffffff007004000`.

B0 is **not** moved by this: it is a static proof about one binary.  The two
device-dependent premises are exactly what is left.

**What E27 added (2026-11-17).**  The second premise was **false**, and the
image says so.  The shipped `DarkSword` finds its target socket by scanning
the physical window for the **process name**, immediately in front of an ICMPv6
checksum marker of an `inpcb`.  On XNU 11417 that adjacency cannot exist:

- the kernel's own `kalloc_type` table gives `site.struct inpcb` a
  `kt_size` of **888** -> kalloc size class **1024**;
- there is **no `site.struct proc` view** in the image (`struct proc` is not a
  typed allocation; the image carries the legacy `proc_task` zone name at
  offset `0x48307`);
- every size class has its **own** zone (`kalloc_type_zarray[MAX_K_ZONE]`,
  `osfmk/kern/kalloc.c:518`), so an 888-byte `inpcb` and a `proc` can never
  share a kernel heap page.

What replaces it is the socket's own fingerprint.  A fresh ICMPv6 datagram
socket has `inp->in6p_cksum = -1` and `inp->in6p_hops = -1`
(`bsd/netinet6/icmp6.c:3322-3323`, `icmp6_dgram_attach()`), i.e. the eight
bytes `0x0000ffffffffffff` at `inpcb+0x150`.  `tools/verify_runtime_offsets.py`
proves this from the **kernel binary** - it pairs the `strh wX,[xR,#0x154]`
with the `str wX,[xR,#0x150]` on the same base and proves both `-1` values
through the preceding `movz`/`movn` pair.

The module was changed accordingly: the scan looks for that fingerprint, and
the candidate is verified **read-only** before anything irreversible happens
(the neighbour's `inp_gencnt` must be the `rwSocket`'s, and the control
`inpcb` derived from `le_prev - list_next` must be the one the scan found).

The proof was then re-run against **all twelve** local kernelcaches
(18.7.1 / 18.7.2 / 18.7.3 / 18.7.6 / 18.7.7 / **18.7.8** / 18.7.9 / 18.7.10
and 22H384 / 22H390, all Darwin 24.6.0): every offset, the `kalloc_type` view,
the zone-name walk and the fresh-socket marker **pass on all twelve**
(`offset_matrix_e27.json`).

So B0 now has **one** open premise, not two: the physical-OOB acquisition.
Everything the module reads out of the kernel is proven; what it cannot be
proved without a device is whether the IOSurface page comes back to the kernel
heap while the copy is in flight.

## B1 - No *upstream* kernel exploit for iOS 18.7.8 (22H352) on A12

Severity: **critical** (hard gate) - the target is covered only by `OurSword`,
and that exploit is still unvalidated on-device.

`-[DOExploitManager availableExploitsForType:EXPLOIT_TYPE_KERNEL]` was empty on
the target, because every authored kernel exploit's range ended at or before
18.7.1 (ClearSword/DarkSword) or targeted much older iOS:

- ClearSword / DarkSword: `15.0-18.7.1` and `26.0-26.0.1`
- kfd (landa/physpuppet/smith): up to 16.6.1
- weightBufs: 15.2-15.5; multicast_bytecopy: 15.0-15.1.1

The port first widened ClearSword/DarkSword to claim `18.7.8`; **that was
reverted** after E27 showed their process-name oracle cannot work on XNU 11417
and their loops never terminate (the app hung at "Exploiting Kernel" because
ClearSword, priority 895, is what the app selected).  `OurSword` is now the only
kernel exploit registered for `18.7.8`, so the app runs it.  The 18.7.2-18.7.7
window stays unclaimed on purpose: that is where the community reports A12
DarkSword being broken, and it was never verified here.

What is now **BINARY-VERIFIED** on 22H352 (experiment-log E14, corrected in E17):

- the kernel carries the same XNU *source* version as 18.7.1
  (`xnu-11417.140.69`), but **not the same XNU build**: 18.7.1 is
  `xnu-11417.140.69.700.6~5`, 22H352 is `xnu-11417.140.69.706.9~1`.  E14's
  "identical struct layouts by construction" argument is therefore retracted;
  every offset the technique depends on was re-verified individually instead
  (E17.1, E17.7);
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
the PPL configuration, or outside the kernel image.  18.7.10 was checked and is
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

**E17 pushes the whole kernelcache through the same treatment and comes back
empty.**  All 427 translation units of the image were swept between 18.7.1 and
18.7.8, the PPL text was diffed, and the interesting TUs were diffed
instruction by instruction:

- XNU: every changed function in `vm_map.c`, `vm_object.c`, `kalloc.c`,
  `copyio.c`, `vm_kern.c`, `memory_object.c` and `uipc_socket.c` differs only by
  *struct-field offsets* (a counter at `vm_map+0xDC` widened to 64-bit at
  `+0xE0`, everything behind it `+8`; `task`/`filedesc`/`pmap` fields `+0xA0`).
  No new branch, no new call, no new check (E17.4);
- PPL: `__PPLTEXT` 33 functions, identical sizes, 7 differ by the same field
  shifts; `__PPLTRAMP` 4/4 identical (E17.5);
- kexts: unchanged (E16.3);
- the offsets the technique uses (`vm_map.flags`=0xD8, `vm_map_entry.flags`=0x48,
  `socket.so_usecount`=0x254, `inpcb.icmp6filt`=0x148) did **not** move.

Consequence: **there is no behavioural mitigation inside the kernelcache** - the
image between the build that works and the build we target contains offset
churn, not a changed decision.  Outside the kernelcache the IPSW manifest diff
(E17.6) shows the AGX GPU firmware (`armfw_g11p.im4p`, A12 = G11P) and the
DeviceTree changed - but the GPU firmware changes in nearly every release, so
it cannot explain a 18.7.2-18.7.7 window by itself.

Note also that **18.7.7 and 18.7.8 ship the same kernel** (both
`xnu-11417.140.69.706.9~1`): whatever the community reports about A12 on 18.7.7
applies to 18.7.8 verbatim, and staying on 18.7.8 buys no kernel-side
advantage over 18.7.7.

What is left, in order: (1) the behaviour of the GPU heap in the AGX firmware
- the physically contiguous `PurpleGfxMem` allocation the OOB stage needs is
backed by firmware that is not in the kernelcache; (2) the device tree;
(3) the exploit's own physical-layout assumptions; (4) the failure may not be
in the kernel primitive at all - it may be the PPL stage (`momentarius`) or the
app-side entitlement path.

**E18 corrects E17 on one point, and it is the important one.**  E17 compared
translation units by address window, which is not comparable across builds.
E18 counts the decisions on real function boundaries and compares the guard and
compare *multisets* per translation unit - a metric that survives a change of
the function boundaries.  With that metric the picture is:

- the exploit's **socket half** is guard-for-guard identical between 18.7.1 and
  18.7.8: `in_pcb.c` 1605/1605 guards and 864/864 compares, `uipc_socket.c`
  2557/2557 and 1313/1313, `icmp6.c` 1629/1629 and 899/899, `vm_kern.c` 307/307,
  `kalloc.c` 312/312, `copyio.c` 489/489 - guard multiset identical, compare
  multiset identical, zero changed chunks in every one of them;
- the exploit's **VM half** did change, and the change lands in exactly one
  release: **18.7.2** (`xnu-11417.140.69.702.20~1`).  `vm_map.c` 3533 -> 3536
  guards, `vm_object.c` 1935 -> 1945, the `vm_fault.c` region 653 -> 670.  From
  18.7.3 on the VM path is stable, and 18.7.8 carries the 18.7.2 shape.

That is the same release where the community reports the A12 DarkSword break
starting, and the VM path is exactly where the primitive lives:
`mach_vm_map(VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE)` is a `vm_map.c` operation
and `vm_object.c`/`vm_fault.c` sit between it and the kext-backed store.  So
E17's "no behavioural mitigation inside the kernelcache" does not hold for the
VM subsystem: there **is** a changed decision inside the image, in the
subsystem the technique depends on, starting at 18.7.2 (E18.3, E18.4).

Two candidates remain, and they are not mutually exclusive: this VM-path
change, and the AGX GPU firmware / device tree that change with every release
and are outside the kernelcache.  The census proves which checks exist, not
what they do to the race, so it cannot decide between them.

**E19 names the changed chunk and narrows the candidate list to one place.**
The exploit's map path was identified by its own `__func__` strings and by the
call graph (`tools/xref_funcs.py`, `tools/callers.py`):

- `vm_map_enter` (`0xfffffff007f4afd0`, 2912 B) - differs from 18.7.1 only
  in the `__LINE__` immediates of its asserts (14 lines, 6 hunks, no mnemonic
  and no branch changed);
- `vm_map_enter_mem_object` (1456 B), its caller (500 B), the lock wrapper
  above it (144 B) and the other four callers of `vm_map_enter` (116/220/240/116 B)
  - **identical**;
- a +-6 KB window around `vm_map_enter_mem_object` (2688 instructions) - 43
  differing blocks, every one the same mnemonic with a different immediate
  (39 assert line numbers, 3 `ldr` + 1 `str` = data offsets `+0x10`/`+0xa0`),
  **zero** control-flow differences;
- `kern_proc.c` (the `proc_info` half): guards 2547 = 2547, compares
  1562 = 1562, guard and compare multisets identical, 0 changed functions.

So the map path and the `proc_info` path of the primitive are clean: no new
check on either.  The **one** measured behavioural change in the VM subsystem
is in `vm_fault.c`: **two pointer-authentication integrity traps** (XNU's
`brk #0xc472` check on a stored pointer) added in exactly 18.7.2 and kept
afterwards (the big function: 11 232 B / 3 traps -> 12 024 B / 5 traps ->
12 080 B / 5 traps; over the whole TU 12 -> 14 -> 14 traps).

Those traps sit on the **page-fault** path - the path of the *physical* half
of the technique (`PurpleGfxMem` -> `mach_make_memory_entry_64` ->
`mach_vm_map`, and the racing `pwritev`), not on the socket half, which was
execution-verified identical on all nine kernelcaches (E15/E16).

That leaves exactly two candidates: the `vm_fault.c` PAC hardening, and the
AGX GPU firmware / device tree outside the kernelcache.  If the breakage is in
the kernelcache, it is in `vm_fault.c`; nothing else in the image changed a
decision on the exploit's paths.

Caveat: the `mach_vm_map` **flags gate** (`mach_vm_map_external`) was not
attributed to a named function - the chain above it is reached through tail
calls and the index over-splits it - so the window comparison starts below
that gate (E19.6).

Note also that **18.7.7 and 18.7.8 ship the same kernel** (both
`xnu-11417.140.69.706.9~1`): whatever the community reports about A12 on 18.7.7
applies to 18.7.8 verbatim, and staying on 18.7.8 buys no kernel-side
advantage over 18.7.7.

What is left, in order: (1) whether the two `vm_fault.c` PAC traps (added in
18.7.2) break the physical-mapping half of the technique - the changed chunk
is now named and its new check is read (E19.4, E19.5); (2) the behaviour of
the GPU heap in the AGX firmware - the physically contiguous `PurpleGfxMem`
allocation the OOB stage needs is backed by firmware that is not in the
kernelcache; (3) the device tree; (4) the exploit's own physical-layout
assumptions; (5) the failure may not be in the kernel primitive at all - it
may be the PPL stage (`momentarius`) or the app-side entitlement path.

Reproduce: `python tools/inspect_firmware.py --version 18.7.8 --build 22H352`.

### The app-side gate (corrected in E18.5)

Upstream's `momentarius/Info.plist` (tag `3.0.10` of `opa334/Dopamine`) is
priority 999, devices `A12`/`A13`, range **15.0 - 26.0.1** - it covers 18.7.8
numerically.  Upstream still reports `Unsupported` on 18.7.8 because
`-[DOEnvironmentManager isSupported]` requires at least one **kernel** exploit
for the device/version (`DOEnvironmentManager.m:778-792`): a PPL bypass alone
is not enough.  Consequence for this port: the PPL stage of the jailbreak on
18.7.8 is already covered by upstream's `momentarius` (it consumes the kernel
r/w the kernel exploit provides), and the open problem is exactly the
**kernel stage** - which needs a technique that either survives the
18.7.2 VM-path change or does not use that path at all.

### Possible directions (NOT yet validated)

1. **Device run of the diagnostic build** - the only measurement that settles
   which half fails (kernel primitive vs PPL vs GPU heap).  The build in
   `artifacts/ci-43893771268/Dopamine.ipa` stops right after the kernel stage
   and before any bootstrap write.
2. ~~**Name the changed VM chunks**~~ - **done in E19**: the changed chunk is
   in `vm_fault.c` and the added check is XNU's pointer-authentication
   integrity trap (`brk #0xc472`), two of them, added in exactly 18.7.2.
   What remains open is not *what* the check is but *whether* it is reached
   by the race - which is a device measurement, not an off-device one.
3. **Compare the AGX firmware / DeviceTree** between 18.7.1 and 18.7.6 in
   detail (the manifests differ; the payload can be fetched with
   `tools/ipsw_manifest.py --fetch`).
4. **Extend XPF / libjailbreak for the 22H352 kernel** so `gatherSystemInformation`
   and `buildPhysRWPrimitive` succeed. This means new hardcoded/dynamic offsets
   and new kernelcache patchfinding, and is a large, offset-heavy task.
5. **Do not** widen the *upstream* `DPSupportedRanges` beyond what is verified.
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
where it was known to work.

Those kernel-side offsets are now **measured**, not assumed (E17.7): the
per-TU displacement census (`tools/struct_offset_census.py`) counts the
reference density of every offset on 22H352 against 18.7.1 and it is
unchanged - `task.map` 0x28: 23/23, `proc.fd` 0xD0: 4/4,
`filedesc.ofiles_start` 0x28: 57/57, `fileproc.glob` 0x10: 1198/1199,
`fileglob.data` 0x38: 257/257, `pmap.ttep` 0x08: 15/15.  The offsets that *did*
move sit *behind* those fields (`task.c` 0x0D48->0x0DE8,
`kern_descrip.c` 0x0640->0x06E0, `vm_pmap.c` 0x0968->0x0A08 - a common `+0xA0`
growth of a struct that comes later), so the PPL bypass's own field accesses
are untouched.  The PPL text itself was diffed instruction by instruction
(E17.5): 33 functions, identical sizes, 22 identical hashes, the 7 differing
ones only by the same field shifts; `__PPLTRAMP` 4/4 identical.

What is **not** verified is the graphics half: the physical BAR `0x206050000`,
the `"uuid"` patchfinder inside the GPU text, the `mrs x8/x29, SCTLR_EL1` hook and
the `IO_MAP_INNER_WRITEBACK` IOSurface mapping. The kext *code* is now cleared
(E16.3: IOSurface / IOMobileGraphicsFamily / AGXG11P are function-identical to
18.7.1), but the patchfinder target lives in the **GPU's physical memory**, which
is not in the kernelcache - `com.apple.AGXG11P` contains zero `"uuid"` hits, so
this half cannot be closed off-device.  The AGX firmware that backs that GPU
memory *does* change between releases (E17.6: `armfw_g11p.im4p` CRC
`0x3d48ff60` on 18.7.1 -> `0x4b404430` on 18.7.8), but it changes in nearly
every release, so it cannot single-handedly explain the window either.
`UNCONFIRMED` without the device.

## B3 - Cannot build the iOS app locally on this host

Severity: **medium** for producing a `.ipa`; the build itself is done.

The build is macOS + Xcode + THEOS + Procursus only (`.github/workflows/main.yml`).
This host is Windows with no `make`, `clang`, `ldid`, or `xcodebuild` (see
`tools/check_environment.py`), so any "built app" claim from this host would be
false. The build is therefore done by the CI workflow `Build IPA`
(`.github/workflows/build-ipa.yml`, `workflow_dispatch`, `macos-latest`), which
produces the `Dopamine-ipa` artifact from the pushed branch.

That workflow has now been run twice: run `43869468471` on `main` succeeded and
the artifact was fetched to `artifacts/Dopamine.ipa` (55,425,987 bytes), and
run `43893771268` (after `OurSword` was added to the Xcode project in
`87bf25b`) succeeded and was fetched to `artifacts/ci-43893771268/Dopamine.ipa`
(55,442,158 bytes).  The IPA carries `Payload/Dopamine.app` with the bootstrap
tarballs, `basebin.tar`, `libjailbreak` / `libxpf` / `libchoma`, and the
Sileo / Zebra debs.  It is **ad-hoc signed** - it needs a personal Apple ID
through Sideloadly before it will install, and that step is deferred until the
user connects the phone.

The second artifact **does contain `OurSword.framework`** (verified by reading
the `Info.plist` out of the IPA): `DPExploitType` = `Kernel`,
`DPFlavorPriority` = 700, `DPSupportedDevices` = `A12`,
`DPSupportedRanges` = `18.7.8`-`18.7.8`,
`DPExploitRequirements` = `contiguousMapping`.  The first artifact does not
contain it at all (0 entries).  The `18.7.8` range entry is in both - that part
is only a selection gate, not a working-exploit claim.

## B4 - Submodule revisions pinned in CI, not in the git index

Severity: **low** for reproducibility (the SHAs are known).

The tree has no gitlink entries in `HEAD` - the submodule directories
(`BaseBin/ChOma`, `BaseBin/XPF`, `BaseBin/opainject`,
`BaseBin/_external/modules/litehook`) are empty on disk and `.gitmodules` points
at paths the index does not track.  The exact upstream revisions are therefore
pinned explicitly in the CI workflow instead
(`.github/workflows/build-ipa.yml:42-45`):

- ChOma `7dccded6bc17081c08f5f5cdbd7a4b051543a825`
- XPF `9e12b8faa7444f6fe7f699aec6b6c96d151455d3`
- opainject `849bb296ea8bc0643a2966485ea3c3c96ebdcd5b`
- litehook `0d9d17afc011d2a8dfe67a4f7803ff99143d0f0d`

`Application/Dopamine/Exploits/kfd/kfd` is a fifth submodule in `.gitmodules`
but has no CI pin and no content locally; the kfd exploit is out of range for
18.7.8 anyway, so it does not affect this port.  `main.yml` uses
`submodules: recursive`, which is a no-op for these paths.

## B5 - No device test

Severity: **medium**.

The task forbids modifying hardware, so no `DEVICE-VERIFIED` claim can be made.
Kernelcaches for 18.7.1/18.7.6/18.7.7/18.7.8/18.7.10 (XR and XS) have been
obtained and provenance-checked (E16.1), so the XNU half of B1/B2 is
binary-verified; the `setsockopt`/`getsockopt` half is execution-verified in
an emulator on all nine builds (E16.2); the kext half is binary-verified (E16.3);
and the whole kernelcache - all 427 TUs, PPL text and kexts - was swept
instruction-by-instruction against 18.7.1 (E17).  E19 then closed the two paths
the technique depends on: the `mach_vm_map` map path and the `proc_info` path
are decision-for-decision identical in 18.7.1 and 18.7.8, and the single
measured change in the VM subsystem is two PAC-integrity traps in `vm_fault.c`
added in 18.7.2 (E19.2-E19.4).  E20 executed those traps on the kernel's own
bytes and named the fields they guard: `vm_map->pmap` (offset `0x40`,
discriminator `0x250c`) and `task->map` (offset `0x28`, discriminator `0x5ef8`),
both computed with clang's own `ptrauth_string_discriminator`.  A kernel write
that lands on either field turns the next read of it into `brk #0xc472` (or a
poisoned-pointer data abort) - a kernel panic.  E21 closed the question for
the primitive itself (OurSword's writes land on unprotected fields), and E22
pinned the one VM-side change to a release: the page-fault path reads
`vm_map->pmap` 3 times on 18.7.1 and 5 times from 18.7.2 on
(`vm_fault_validate_cs()`, `vm_fault.c:3201-3202`).  What remains unverified
is the physical-OOB acquisition half, the GPU-resident patchfinder, and any
actual execution on hardware.

## B6 - Can OurSword's write land on a PAC-protected field?

Severity: **high** -> **RESOLVED in E21** (answer: no).

E20 gave the answer's *shape*: a kernel write that lands in a `__ptrauth`
field is not a silent corruption, it is a kernel panic at the next read of
that field.

E21 closed the question by building the kernel's **complete** authentication
surface (`tools/pac_auth_census.py`): 152 810 authentication sites in 18.7.8
over 187 distinct field offsets, with the discriminator, the type name (where
it is one of the 94 known XNU types) and the offset of every one of them.
The `0xc471` and `0xc470` brk classes, which E20 had missed, turn out to
guard return addresses and code pointers - no struct field is involved.

OurSword performs three kernel writes:

| write | target | type | PAC-protected? |
| --- | --- | --- | --- |
| `inpcb.inp6_icmp6filt` | `0x148` | `struct icmp6_filter *` (plain pointer) | **no** |
| `inpcb.inp6_cksum` + `inp6_hops` | `0x150` | int + short | **no** (not pointers) |
| `socket.so_usecount` | - | `int` | **no** (a counter) |

- Offset `0x150` is authenticated **zero** times in the whole kernel.
- Offset `0x148` is authenticated exactly **2** times, both in the AOP audio
  kext (`AOPAudioLPMicInDevice`), not the BSD stack.
- `icmp6.c` (the TU that consumes the filter) contains **zero** PAC sites;
  the filter is loaded with a plain `ldr x8, [x8, #0x148]` in the shipping
  `icmp6_ctloutput`.
- `struct icmp6_filter` is `{ u_int32_t icmp6_filt[8]; }` - the object the
  field points to holds no pointers at all.

**So the socket-corruption primitive is PAC-safe on 18.7.8.**  The PAC traps
only restrict the *later* arbitrary-krw stage: writing a raw value into any
of the 187 authenticated offsets is a panic generator, and `vm_map->pmap`
(`0x40`) and `task->map` (`0x28`) are the two the VM path walks.

E22 then pinned the one VM-side behavioural change to a release: 18.7.1 reads
`vm_map->pmap` **3** times inside the page-fault function, 18.7.2 reads it
**5** times, 18.7.8 reads it **5** times - the same instructions.  The two
extra reads are `vm_fault_validate_cs()`'s `current_task()->map->pmap` and
`current_thread()->map->pmap` (`osfmk/vm/vm_fault.c:3201-3202`), i.e. a
corruption detector on the fault path, not a protection of the primitive.

What remains unverified is the physical-OOB acquisition half, the
GPU-resident patchfinder, and any actual execution on hardware.

## B7 - The escalation stage may not write `vm_map->pmap` on 18.7.2+

Severity: **medium -> low for OurSword** (offline, actionable, and it changes
what the exploit may do after the primitive).

Since 18.7.2 the page-fault path authenticates the pmap pointer of the
faulting process's own map (`vm_fault_validate_cs()`, `vm_fault.c:3201-3202`).
A kernel write that lands on `vm_map->pmap` (`0x40`) of the current map is
therefore fatal at the **next page fault of that process** - on 18.7.1 the
same write was silent.

Consequences for the port:

- The DarkSword flow must not redirect the current map's pmap (a classic
  "point the map at the kernel pmap" step would now panic instead of working).
- `task->map` (`0x28`, discriminator `0x5ef8`) is the second field on the same
  path and must be treated the same way.
- If the technique does need such a write, it has to *re-sign* the field
  (`ptrauth.sign` with the key of `ptrauth_key_process_independent_data` and
  the modifier `0x250c | address-of-field`), which is not available from
  userland - so the step has to be replaced, not patched.

**E23 downgraded this for our own exploit.**  The emulated chain performs
exactly three kernel writes, and the emulator now watches *every* kernel write
the chain makes (one choke point, `_kernel_write`, with the PAC guard on it -
before E23 the guard watched a path the chain never took, so the stage was
vacuous).  The recorded overlap list is **empty**, and the modelled
`vm_fault_validate_cs()` returns "no PAC-protected field was touched" on both
18.7.8 and 18.7.1.  So for **OurSword** the 18.7.2 hardening cannot fire:
the chain only writes `inpcb.inp6_icmp6filt` (`0x148`), `inp6_cksum`/
`inp6_hops` (`0x150`) and `socket.so_usecount` - none of which is an
authenticated field, and none of which is `vm_map->pmap` or `task->map`.

The blocker stays **open for the upstream `ClearSword`/`DarkSword` flows**,
whose escalation stage is not in this repository's emulation, and for any
*future* OurSword stage that would redirect a map.  The negative test exists:
`python tools/oursword_emu.py --fault pac` shows what the harness would
report if a write did land there.

The device run (next action 1) is what tells us which half actually fails;
if the failure is a panic on the fault path, this blocker is the one that
bit.

## B8 - The leak path was unreachable by the census (closed in E29)

The per-TU census (E18) is built on the `__FILE__` anchors that survive in
the stripped kernelcache, and three translation units that the exploit's first
stage runs through have **none** in either build: `proc_info.c`,
`socket_info.c`, `kern_fileport.c`.  Nothing in E17/E18/E22 could look at
them, so the path that produces the buffer the module reads `inp_gencnt` from
was - until E29 - the one part of the kernel side that had never been read
out of the image.

E29 reads it out of the image with `tools/socket_info_probe.py`:

- `sizeof(struct socket_fdinfo)` = **0x318** in all fourteen local
  kernelcaches (the `mov w2, #SIZE` of the copyout call in
  `pid_socketinfo()`);
- the gencnt is read from **`inpcb+0x78`** and written to
  **`socket_info+0xf8`**, so it lands at **buffer+0x110** - the constant the
  module hardcodes - in every build;
- `pid_socketinfo()` is byte-identical in all fourteen; `fill_socketinfo()`
  differs only in the newest four, by one global that moved `0x50` bytes
  inside `__DATA_CONST`, and that change lands *after* the target.

So the leak path is **byte-identical between 18.7.1 and 18.7.8**, and Apple's
own DarkSword patch (CVE-2025-43510 / CVE-2025-43520, both fixed in 18.7.2
and 26.1) did **not** touch it - it was aimed at the memory-management / VM
path, exactly where E18 and E22 measured the first behavioural change.

**This blocker is closed.**  It does not close B0: nothing here says the
technique still works on the device.

## B9 - `mach_vm_map` flags gate attributed; equivalence remains open (E30)

The missing `vm_user.c` / `mach_vm.c` `__FILE__` anchors prevented the
per-TU census from covering the gate. E30 finds it through the indexed call
graph, but attribution is not complete binary or semantic verification:

- The historical 26-row chain mapping has 25 **normalized matches, not byte
  identity**: normalization folds external branch targets and ADRP-related
  operands. XS chain counts of 26 (18.7.8) versus 27 (18.7.1) are an index
  artifact, not proof of behavior.
- Explicit gate windows A `0xfffffff007e6d494` / B `0xfffffff007e69494`
  are **1972 bytes / 493 instructions each**. With only internal branch
  targets relative and external/data addresses retained, **44 normalized
  lines differ**: 21 `adrp`, 20 `bl`, 1 `b`, 2 `ldr`. At `+0x158` /
  `+0x160`, `ldr` offsets B `0x638` / `0x640` become A `0x6d8` /
  `0x6e0`. The mask `and` and following `stlr` are unchanged; the earlier
  exact hash match was folded only.
- Exact-immediate recount confirms **46 sites per XS image** (`and` 42,
  `ands` 1, `tst` 2, `eor` 1). The old 49-site count included longer
  constants through substring matching. Constant counts cannot exclude new
  checks that reuse constants or use register operands.
- The tool reports **352 indexed callees**, five failing normalized match;
  skeleton matches cannot exclude new behavior. The 4156-byte indexed span
  A `0xfffffff009faea20` / B `0xfffffff009fa6990` is truncated. A's first
  `retab` is at `0xfffffff009fb0a08` (8188-byte window through it), followed
  by more code. The historical "114 changes, all relocation-related"
  whole-function conclusion is withdrawn for lack of reproducible verified
  bounds; E30.6 retains the earlier table report as provenance.
- The **116-byte** helper A `0xfffffff008346788` / B `0xfffffff008341940`
  remains confirmed: only byte offsets **80 and 81** differ, both in `bl`
  displacement.

`anchor_diff` uses explicit file-backed windows, retains external/data
addresses, and proposes prefix candidates heuristically, not as proof.
`func_align` requires explicit `--size`, without first-`ret` stopping or
automatic classification.

**Attribution is resolved; equivalence remains open.** There is no proof
that the whole image lacks new validation or mitigation, or that a hardware
failure must originate outside it. B0 and owned XS 18.7.8 hardware viability
remain unvalidated.

## Recommended next actions

1. **Continue the offline equivalence audit:** resolve gate external targets
   and data references, and establish reproducible bounds for large code spans.
   The exact-immediate mask recount is complete. Do not treat folded hashes
   or mnemonic skeletons as semantic proof.
2. **Retain E24 as bounded static evidence:** its AGX/AOP and DeviceTree
   comparisons report stamp/property differences, not measured runtime heap
   behavior. They do not rule out every cause outside the kernelcache.
3. **Keep one selected exploit per attempt; stop after a `run` error.** The
   uncommitted ClearSword / DarkSword / OurSword fallback was removed from
   the app, not shipped or exercised by a user/device run (E30.7).
   `DOExploit.run` promises no rollback; ClearSword `socket.c:197-235`
   can return `KERN_FAILURE` after pointer corruption, and `deinit` is a
   no-op. Do not retry another module in potentially corrupted kernel state.
   The diagnostic artifact's stop before bootstrap does **not** guarantee
   no kernel/device risk. Immediate phone testing is not the next action;
   no signing, installation, or device run is authorized by this audit.
4. Keep XPF offset work conditional on independently established primitive
   viability; no app/tool changes are made in this documentation correction.
5. Make no support changes now. Offline findings do not replace build and
   hardware validation.
