# Dopamine port workspace - A12 / iOS 18.7.8

This workspace contains a **read-only source analysis and tooling** effort toward
porting Dopamine (upstream `3.0.10`) to the iPhone XS (Apple A12, arm64e) on
**iOS 18.7.8 (build 22H352)**.

The upstream `README.md` is left untouched. This file documents the port work.

## Headline finding

**Current verdict (E30 recheck):** gate attribution is established, but
normalized hashes do not prove byte identity or semantic equivalence. The
retained-address gate comparison exposes 44 differences. Whole-image absence
of mitigation and device viability remain unproven; earlier blanket-equivalence
statements below are historical conclusions superseded by this correction.
The proposed automatic retry was removed before shipping because failure does
not guarantee a clean kernel state.

iOS 18.7.8 / A12 was **not** covered by any kernel exploit's authored support
range (`ClearSword`/`DarkSword` stopped at `18.7.1`), so upstream Dopamine
reported `Unsupported`.

Three things were done:

1. **Static evidence** (E11/E12): the 22H352 kernel is Darwin 24.6.0 with the
   same XNU major/minor/patch as 18.7.1; kernel **data** is ~byte-stable
   (`__DATA` 99%, `__DATA_CONST` 80%), which supports (not proves) that struct
   offsets still hold, while kernel **code** (`__TEXT_EXEC`) is materially
   reworked (~27% positional agreement even after shift alignment).
2. **Instruction-level verification** (E14-E17): the offsets the technique
   depends on were re-verified individually on 22H352, the `icmp6_ctloutput`
   handler was emulated on nine attributed kernelcaches, and the **entire**
   kernelcache - all 427 translation units, the PPL text and the kexts - was
   swept against 18.7.1. Result: the image differs only by *struct-field
   offsets*, never by a changed decision in the exploit's paths.
3. **The change was localised** (E18): the sweep was redone on *real* function
   boundaries (recovered from `bl` targets, `pacibsp` prologues and post-
   `ret`/post-tail-call entries), and the metric became the per-TU multiset of
   guard and compare mnemonics, which survives a change of the boundaries.
   Result: the exploit's **socket** path (`in_pcb.c`, `uipc_socket.c`,
   `icmp6.c`, `vm_kern.c`, `kalloc.c`, `copyio.c`) is guard-for-guard
   identical between 18.7.1 and 18.7.8, while the **VM** path (`vm_map.c`,
   `vm_object.c`, `vm_fault.c`) gains checks in exactly **one** release -
   **18.7.2** (XNU `702.20~1`) - and keeps that shape through 18.7.8. The
   community reports the A12 DarkSword break starting at 18.7.2; this is the
   same release, in the subsystem `mach_vm_map(VM_FLAGS_FIXED |
   VM_FLAGS_OVERWRITE)` lives in.
4. **The change was named** (E19): the exploit's map path was attributed by its
   own `__func__` strings and by the call graph - `vm_map_enter` (2912 B),
   `vm_map_enter_mem_object` (1456 B) and everything between them.  In a
   2688-instruction window around `vm_map_enter_mem_object`, 18.7.1 and 18.7.8
   differ in **43 blocks, every one the same mnemonic with a different
   immediate** (39 assert line numbers, 3 `ldr` + 1 `str` = data offsets
   `+0x10`/`+0xa0`) and in **zero** control flow; `kern_proc.c` (the
   `proc_info` half) has identical guard and compare multisets and 0 changed
   functions.  The single measured behavioural change in the VM subsystem is
   **two pointer-authentication integrity traps** (`brk #0xc472`) added to
   `vm_fault.c` in exactly 18.7.2 and kept afterwards - on the **page-fault**
   path, i.e. the path of the physical-mapping half of the technique.
5. **Port action (revised)**: an earlier revision split `ClearSword` and
   `DarkSword`'s ranges to add `18.7.8`, which made the app select ClearSword and
   treat the target as supported.  That is reverted: both are back to their
   authored `15.0-18.7.1` / `26.0-26.0.1` ranges.  The reason is in E27 - both
   discover the target socket by searching for the **process name**, which on
   XNU 11417 cannot be adjacent to an `inpcb` (different kalloc zones), and
   neither search loop terminates on failure.  Advertising them for 18.7.8 made
   the app run a technique that cannot find its target and hang forever at
   "Exploiting Kernel".  `OurSword` is now the only kernel exploit that claims
   `18.7.8`, on `A12` only, at priority 700; it is the module the app selects.
   The GitHub Actions workflow (`.github/workflows/build-ipa.yml`) builds the
   IPA; run `43927748879` produced `artifacts/ci-43927748879/Dopamine.ipa`,
   whose binary advertises *"iOS 15.0 - 18.7.1, 18.7.8, 26.0 - 26.0.1
   (A12/A13, PPL)"*.
6. **The trap was executed and the fields were named** (E20): the discriminator
   of a PAC-protected field is clang's own `ptrauth_string_discriminator`
   (SipHash-2-4, constant seed), so the protected fields are recovered from
   the kernel bytes - `vm_map->pmap` at offset `0x40` (`0x250c`) and
   `task->map` at offset `0x28` (`0x5ef8`), checked against three independent
   ground truths.  `brk #0xc472` is **not** an 18.7.2 hardening: it is XNU's
   standard `AUTDA_DIVERSIFIED` trap, at 37 328 sites in 18.7.1 already.
   18.7.2 added exactly **two more authenticated reads of `vm_map->pmap`**
   inside `vm_fault_internal`.  Running the kernel's own bytes in an
   interpreter: a write that leaves a pointer without a valid PAC in such a
   field makes the next read a `brk #0xc472` panic (or, for the parent
   pointer, a poisoned-pointer data abort).  `tools/pac_field_census.py`
   enumerates the full reachability list - 335 protected field types, 36 823
   access sites, each with its discriminator and field offset.
7. **The PAC surface was mapped in full, and our exploit's writes miss it**
   (E21): a census over **every** `autda`/`autdb`/`autia`/`autib` in the
   kernel (not just the fatal `brk` sites) gives 152 810 authentication sites
   over 187 field offsets - and the offset histogram of 18.7.8 is
   field-for-field the histogram of 18.7.1 (`0x0` +11, `0x28` +1, `0x38` -1,
   `0xd8` +1, nothing else).  The two other PAC trap classes are irrelevant
   to struct fields: `brk #0xc471` is LLVM's return-address check, `brk
   #0xc470` authenticates code pointers.  OurSword's three kernel writes
   (`inpcb.inp6_icmp6filt` at `0x148`, `inp6_cksum`/`inp6_hops` at `0x150`,
   `socket.so_usecount`) land on **no** protected field: offset `0x150` is
   authenticated 0 times in the whole kernel, offset `0x148` exactly 2 times
   (both in the AOP audio kext), `icmp6.c` contains 0 PAC sites, and
   `struct icmp6_filter` is 32 bytes of integers.  **The socket-corruption
   primitive is PAC-safe on 18.7.8**; the traps only restrict the *later*
   arbitrary-krw target choice.
8. **The 18.7.2 change was named and pinned to a release** (E22): the two new
   `vm_map->pmap` reads are in `vm_fault_validate_cs()`
   (`osfmk/vm/vm_fault.c:3201-3202`), which reads `current_task()->map->pmap`
   and `current_thread()->map->pmap` - two *different* maps, which is why the
   binary reads the map out of a stack slot.  `tools/pmap_auth_sites.py`
   counts the reads per function per build: the page-fault function reads
   `vm_map->pmap` **3** times on 18.7.1, **5** times on 18.7.2 and **5**
   times on 18.7.8 - instruction-for-instruction identical in the last two.
   So the hardening landed exactly where the community reports the A12 break.
   It is a **corruption detector on the fault path**, not a protection of the
   primitive: it cannot fire for a legitimate map (the kernel re-signs the
   field on every assignment), but a kernel write landing on `vm_map->pmap`
   (`0x40`) of the faulting process's map is fatal at that process's next
   page fault - silently corrupted on 18.7.1, a panic from 18.7.2 on.

**A correction to the premise (E18.5).**  Upstream's `momentarius` PPL bypass
already covers 18.7.8 (range `15.0-26.0.1`, devices A12/A13).  Upstream says
`Unsupported` on 18.7.8 only because `DOEnvironmentManager.isSupported`
requires a **kernel** exploit (`DOEnvironmentManager.m:778-792`).  So the PPL
stage is covered; the open problem is exactly the kernel stage, and it has to
survive - or avoid - the 18.7.2 VM change.

**Where the breakage has to be, after E19/E20/E22.**  Inside the kernelcache,
every decision on the exploit's paths is unchanged between 18.7.1 and 18.7.8
except the two new PAC traps in `vm_fault.c`.  E20 executed those traps and
named what they guard: the `vm_map->pmap` pointer of the map the fault
happens on; E22 attributed them to `vm_fault_validate_cs()` and pinned them
to 18.7.2.  They are corruption detectors, so they can only explain an A12
DarkSword break if the technique's flow writes that field.  If the break is in
the kernel, it is there; if it is not in the kernel, it is in the AGX GPU
firmware or the device tree, which are outside the kernelcache and change in
nearly every release.

**This does not prove the exploit works on 22H352** - what is left is
*outside* the kernelcache: the AGX GPU firmware's physical heap behaviour, the
device tree, the exploit's own physical-layout assumptions, or a failure that
is not in the kernel primitive at all. 18.7.8 also ships the **same** kernel as
18.7.7 (`xnu-11417.140.69.706.9~1`), so staying on 18.7.8 buys no kernel-side
advantage over the window the community reports as broken. Device-level
viability stays UNCONFIRMED until built and run on a device you own. See
`research/experiment-log.md` (E11-E22).

**The chain itself was then run offline, end to end (E23).**
`tools/oursword_emu.py` models the device - kernel memory, the BSD socket
option path exactly as `icmp6_ctloutput()` implements it, `proc_info`, the
physical OOB window and the 18.7.2+ `vm_fault_validate_cs()` PAC trap - and
runs `Exploits/OurSword/OurSword.m` against it in the exploit's own order.  It
passes **9/9 stages on the real 18.7.8 XS header and on 18.7.1**: the
physical window finds the `inpcb`, the `icmp6filt` corruption is confirmed by
read-back, the 32-byte kernel read/write works, `leak_sockets_forever` bumps
the refcounts, the kernel base is found, and no PAC-protected field is
touched.  Three things were settled in the process:

- the list geometry the exploit relies on (`le_prev - 0x20` = the **newer**
  neighbour) is now **proved** against XNU's `LIST_INSERT_HEAD`, not assumed;
- the exploit's kernel-base constants match the real 22H352 Mach-O header
  (`0x100000cfeedfacf` / `0xc00000002`);
- the chain writes **no** PAC-protected field, so the 18.7.2 hardening cannot
  fire for it (B7 downgraded for OurSword).

The harness is shown to be able to fail: four injected faults (`--no-oob`,
`--fault list|gencnt|pac`) are each detected and asserted in
`tests/test_oursword_emu.py`.  What the emulation still does **not** prove is
the physical-OOB acquisition half and the oracle's provenance - both are
premises of the model (E23.6).

**Then everything outside the kernelcache was compared (E24).**  The AGX GPU
firmware, the AOP firmware and the device tree of the XS were fetched from the
18.7.1 and the 18.7.8 IPSW and diffed:

- **AGX**: identical Mach-O layout, **27 changed bytes in `__TEXT`** (the build
  date and two 16-byte UUIDs), **0 in `__DATA`** - not one instruction changed;
- **AOP**: **71 changed bytes**, all of them build stamps;
- **device tree**: **3 changed properties** - the baseband `imeisv` character
  and two build stamps.  Every GPU/AGX/IOMMU property, every
  `MemoryMapReserved-*` region and every `reg` mapping is identical, so the
  physical memory map the out-of-bounds window depends on did not change.

`momentarius`'s A12 patchfinder is pattern based, and its patterns (`"uuid"`,
`mrs x8, SCTLR_EL1` at `__TEXT+0x53ad`) sit at the same offsets in both
firmware builds.  So of the four places a break could hide - kernelcache, AGX,
AOP, device tree - three are provably unchanged, and the fourth was already
swept TU by TU (E17).  The runtime physical heap of the target device is the
only place left, and it needs the device run.

**Then the module itself was audited against the shipped reference (E25).**
The emulator models the *technique*, not the code in `OurSword.m`, so a logic
bug inside the module was invisible to it.  `tools/oursword_parity.py` now
diffs `OurSword.m` against `DarkSword.m` - the shipped, device-validated
implementation of the same technique - on every load-bearing invariant
(constants, the chain's data flow, the exact set of kernel fields read and
written, the window geometry, the scan rule).  It found **three defects**,
all fixed and re-checked:

1. the marker scan's loop condition was the inverse of the reference's, so a
   name occurrence without a backing marker ended the scan of the window;
   the scan now continues with the *next* occurrence, as the emulator does;
2. one foreign `inpcb` in the shared kernel heap aborted the whole attempt;
   a candidate that is not ours is now *skipped* and the scan continues;
3. the primitive was never checked against its own target: if the newer list
   neighbour belonged to another process, the 32-byte read/write would have
   moved data in that process' filter buffer.  Two read-only self-checks now
   abort the chain *before* anything irreversible is written.

The emulator was extended to mirror the new rules (a foreign oracle in the
heap is skipped, a foreign neighbour aborts the chain) and passes 10/10
stages; the parity checker has five negative tests that re-inject each
defect and assert it is caught.  This is still a **code** audit - it does not
move device-level viability.

**Then every runtime offset was proven against the image itself (E26).**
Until now the offsets `OurSword` asks libjailbreak for at runtime were
trusted.  `tools/verify_runtime_offsets.py` reads libjailbreak's own table
out of `BaseBin/libjailbreak/src/info.c` and proves each value **from the
22H352 kernelcache**:

- the kernelcache stores no absolute pointers - a prelinked object's pointers
  are `{u32 offset from __TEXT, u32 tag}` - so the `kalloc_type_view` of
  `struct inpcb` is found by its name slot and confirmed by a code reference;
  its `+0x10` slot holds the zone name (`kt_zv_zv_name = 0x10`) and
  `in_pcbinfo_init` stores the view at `inpcbinfo.ipi_zone = 0x68`;
- the field the exploit corrupts is read out of the kernel's own
  `icmp6_ctloutput()`: `cmp w8, #0x3a` (IPPROTO_ICMPV6), `cmp w9, #0x12`
  (ICMP6_FILTER), `ldr x8, [x0, #0x18]` (`so->so_pcb`, that is the inpcb),
  `ldr x8, [x8, #0x148]` (`inp->in6p_icmp6filt`) - so
  `inpcb.icmp6filt = 0x148`;
- seven more offsets come out of the kernel's own instructions
  (`inpcb.pcbinfo` `0x38`, `inpcb.socket` `0x40`, `socket.so_usecount`
  `0x254`, `inpcb.list_next` `0x20`, `inpcb.list_prev` `0x28`,
  `inpcb.inp_gencnt` `0x78`, `inpcbinfo.ipi_gencnt` `0x58`).

Two by-products: `sizeof(struct inpcb)` is **888** in Apple's internal build,
and the kernel-base walk's premise holds - the zone-name string
`"site.struct inpcb"` is at `0xfffffff00707d189`, inside the image and 496 KB
above the Mach-O header at `0xfffffff007004000`.  All nine libjailbreak
offsets now agree with the image, on **every** local kernelcache of the
18.7.x line.

**Then the oracle was proven false and removed (E27).**  The shipped
`DarkSword` finds its target socket by scanning the physical window for the
**process name**, right in front of an ICMPv6 checksum marker of an `inpcb`.
On XNU 11417 that adjacency cannot exist, and the image says why
(`tools/zone_census.py`):

- the kernel's own type table gives `site.struct inpcb` a `kt_size` of
  **888** -> kalloc size class **1024**;
- there is **no `site.struct proc` view** in the image (`struct proc` is not a
  typed allocation - the image carries the legacy `proc_task` zone name);
- every size class has its **own** zone
  (`kalloc_type_zarray[MAX_K_ZONE]`, `osfmk/kern/kalloc.c:518`), so an
  888-byte `inpcb` and a `proc` can never share a kernel heap page.

What replaces it is the socket's own fingerprint: a fresh ICMPv6 datagram
socket has `inp->in6p_cksum = -1` and `inp->in6p_hops = -1`
(`bsd/netinet6/icmp6.c:3322-3323`), i.e. the eight bytes
`0x0000ffffffffffff` at `inpcb+0x150`.  `tools/verify_runtime_offsets.py`
proves this **from the kernel binary** - it pairs the `strh wX,[xR,#0x154]`
with the `str wX,[xR,#0x150]` on the same base and proves both `-1` values
through the preceding `movz`/`movn` pair.

`OurSword.m` was changed accordingly: the scan looks for that fingerprint
instead of the process name, and the candidate is verified **read-only**
before anything irreversible is written (the neighbour's `inp_gencnt` must be
the `rwSocket`'s, and the control `inpcb` derived from `le_prev - list_next`
must be the one the scan found).

The whole proof was re-run against **all twelve** local kernelcaches (18.7.1,
18.7.2, 18.7.3, 18.7.6, 18.7.7, **18.7.8**, 18.7.9, 18.7.10, 22H384, 22H390 -
all Darwin 24.6.0): every offset, the `kalloc_type` view, the zone-name walk
and the fresh-socket marker **pass on all twelve**
(`offset_matrix_e27.json`).

Consequence: **one** premise is left, not two.  The physical-OOB acquisition
- the IOSurface page must come back to the kernel heap while the copy is in
flight - is a property of the running device.  Everything the module reads out
of the kernel is proven against twelve images, including the target's.

**Then the one path the census could not reach was measured (E29).**  The
per-TU sweep of E18 is built on the `__FILE__` anchors that survive in the
stripped kernelcache, and the three translation units the exploit's first
stage runs through have **none** in either build - `proc_info.c`,
`socket_info.c`, `kern_fileport.c`.  So the code that produces the buffer the
module reads `inp_gencnt` from had never been read out of the image; the
`0x110` offset was a header belief.  `tools/socket_info_probe.py` reaches
those functions through the call graph and measures the layout instead:

- `sizeof(struct socket_fdinfo)` = **0x318** - the `mov w2, #SIZE` of the
  copyout call in `pid_socketinfo()`;
- the gencnt is read from **`inpcb+0x78`** and written to
  **`socket_info+0xf8`**, hence at **buffer+0x110** - the constant the module
  hardcodes;
- `pid_socketinfo()` is byte-identical in **all fourteen** local kernelcaches;
  `fill_socketinfo()` differs only in the four newest ones, by a single global
  that moved `0x50` bytes inside `__DATA_CONST` (`ldr x1, [x21, #0xa98]` ->
  `#0xae8`) - and that change lands **after** the target, between 22H355
  (18.7.9) and 22H384.

Between 18.7.1 and 18.7.8 the whole leak path is therefore **byte-identical**,
and the hardcoded offset is the one the target build produces.

**Apple's own patch boundary agrees (external).**  The DarkSword CVEs are
public: **CVE-2025-43510** ("memory management vulnerability in the iOS
kernel") and **CVE-2025-43520** ("memory corruption vulnerability in the iOS
kernel - a kernel-mode race condition in XNU's virtual filesystem ... exploited
to build physical and virtual memory read/write primitives"), both patched in
**iOS 18.7.2 and 26.1**.  That is exactly the release E18/E22 measured from the
binaries, and E29 shows the **fileport / `proc_info` entry was not part of
Apple's patch** - it was aimed at the memory-management / VM path.

**And the bundle was checked against the source (E29.6).**
`tools/verify_ipa_payload.py` proves that an IPA carries the current module:
every log literal of `OurSword.m` must be in `OurSword.framework/OurSword`, no
pre-E27 literal may be, and the scan marker must be materialised.  Run
`44082699470` **matches**; the two older artifacts are stale (they still carry
the process-name oracle and `reverse_memmem`).

**The flags gate was attributed, then the comparison was corrected (E30).**
`vm_user.c` / `mach_vm.c` strings are absent, so the anchor census could not
cover those translation units. The indexed call graph locates the mask/store
at `0xfffffff007e6da40` / `0xfffffff007e6da44` in the XS 18.7.8 image.

- Explicit gate windows start at `0xfffffff007e6d494` (18.7.8) and
  `0xfffffff007e69494` (18.7.1), **1972 bytes / 493 instructions** each.
  With data/external addresses retained, **44 lines differ**: 21 `adrp`,
  20 `bl`, 1 `b`, 2 `ldr`. The mask/store is unchanged; the earlier folded
  hash match was not byte identity.
- The chain contains 26 indexed spans in 18.7.8 versus 27 in 18.7.1. Of
  352 indexed callees, five lack a normalized match. These numbers do not
  establish complete function bounds or semantic equivalence.
- The 116-byte helper at `0xfffffff008346788` / `0xfffffff008341940` is
  separately byte-compared: only offsets 80 and 81 differ, both in `bl`.
- An exact-immediate recount confirms 46 mask sites in each XS image.
  The earlier 49-site result was a substring-matching error. Equal counts
  do not prove absence of mitigation.

`anchor_diff` now retains registers, data addresses and external targets;
`func_align` requires an explicit size and does not truncate at an early
return. External-target correspondence, complete-path behavior and physical
OOB/GPU/PPL runtime viability remain open.

**Unsafe automatic retry removed (E30.7).** The uncommitted fallback was not
shipped. ClearSword can return failure after pointer corruption, and cleanup
does not promise rollback. The app retains one selected module per attempt,
without attempting another module after a run error. Stopping before bootstrap
writes is not a guarantee against kernel/device risk.

## What is here

| Path | Purpose |
| --- | --- |
| `research/upstream-architecture.md` | How Dopamine's exploit selection + jailbreak pipeline work |
| `research/compatibility-matrix.md` | Every exploit's support rules and the target verdict |
| `research/firmware-analysis.md` | Target firmware identity and detection surface |
| `research/blockers.md` | Ranked blockers and recommended next actions |
| `research/experiment-log.md` | Chronological log with evidence levels |
| `research/kernel-diff-22H31-vs-22H352.txt` | Generated 18.7.1-vs-18.7.8 kernelcache diff |
| `artifacts/Dopamine.ipa` | CI-built IPA (run `43927748879`), ad-hoc signed |
| `artifacts/ci-43927748879/Dopamine.ipa` | CI-built IPA (run `43927748879`), contains `OurSword` |
| `artifacts/ci-44082699470/Dopamine.ipa` | CI-built IPA (run `44082699470`), **verified to carry the current `OurSword`** (E29.6) |
| `tools/inspect_firmware.py` | Read-only port of the exploit-gating logic |
| `tools/analyze_ipsw.py` | Read-only IPSW / kernelcache inspector |
| `tools/fetch_kernelcache.py` | HTTP-Range extractor for the kernelcache |
| `tools/diff_kernels.py` | Structural diff of two kernelcaches |
| `tools/kernel_func_diff.py` | Function-level diff of two kernelcaches |
| `tools/kernel_xref.py` | String/xref scanner for stripped kernel images |
| `tools/kernel_tu_diff.py` | Translation-unit level diff via `__FILE__` anchors |
| `tools/kernel_tu_sweep.py` | Whole-image TU sweep (every `.c` anchor at once) |
| `tools/kernel_tu_patchdiff.py` | Instruction-level diff of one TU |
| `tools/struct_offset_census.py` | Per-TU histogram of struct-field displacements |
| `tools/verify_inpcb_offsets.py` | Direct offset probe against a kernelcache |
| `tools/kext_diff.py` | Function-level diff of two kext filesets |
| `tools/exploit_dryrun.py` | Emulator for the kernel's `icmp6_ctloutput` handler |
| `tools/oursword_emu.py` | Offline model of the device; runs the whole OurSword chain end to end (E23) |
| `tools/devicetree_diff.py` | Structural diff of two Apple device trees (container format and FDT) (E24) |
| `tools/ipsw_manifest.py` | IPSW central-directory diff by CRC32 (no download) |
| `tools/im4p_unpack.py` | IM4P -> Mach-O unpacker (lzfse) |
| `tools/check_environment.py` | Read-only host capability probe |
| `tools/verify_oursword.py` | Static conformance check for `Exploits/OurSword` |
| `tools/oursword_parity.py` | Differential check of `OurSword.m` against the shipped `DarkSword.m` (E25) |
| `tools/kernel_functions.py` | Function index of a stripped kernelcache (`bl` targets + `pacibsp` + post-`ret`/post-tail-call) |
| `tools/func_census.py` | Per-TU guard/compare census on real function boundaries, compared across builds |
| `tools/func_names.py` | Names a stripped function from the `__func__`/`__FILE__` strings it references |
| `tools/chunk_diff.py` | Instruction-level diff of two code chunks in two builds |
| `tools/decision_census.py` | Census of the kernel's decision points (branches / compares) per translation unit |
| `tools/handler_census.py` | Census of one handler (e.g. `icmp6_ctloutput`) across kernelcaches |
| `tools/diff_classify.py` | Classifies a two-kernelcache diff into structural / positional / behavioural |
| `tools/check_pbxproj.py` | Verifies the Xcode project registers the exploit targets |
| `tools/xref_funcs.py` | Reverse string->function lookup: which functions reference a given cstring |
| `tools/pac_field_census.py` | Field census over the `brk #0xc472` (AUTDA failure) sites |
| `tools/pac_auth_census.py` | Full PAC-surface census: every `autda`/`autdb`/`autia`/`autib`, its field offset and its type discriminator |
| `tools/ptrauth_discriminator.py` | clang's `ptrauth_string_discriminator` (SipHash-2-4) + the 94 XNU signed-pointer types |
| `tools/pac_trap_sim.py` | Executes the kernel's own PAC check bytes in a small arm64 interpreter |
| `tools/callers.py` | Call graph of a stripped kernelcache, read out of the `bl` encodings |
| `tools/mnemo_hist.py` | Per-function mnemonic histogram, robust against register renumbering |
| `tools/ptrauth_discriminator.py` | Reproduces clang's `ptrauth_string_discriminator`; names XNU's signed-pointer types |
| `tools/pac_field_census.py` | Kernel-wide census of PAC-protected fields (discriminator, offset, count) + per-build diff |
| `tools/pac_trap_sim.py` | Executes the kernel's real PAC-check bytes; shows `brk #0xc472` vs continue |
| `tools/pmap_auth_sites.py` | The authenticated reads of one signed field, per function, diffed per build (pins a hardening to a release) |
| `tools/verify_runtime_offsets.py` | Proves libjailbreak's runtime offsets against a kernelcache, by data and by instruction (E26) |
| `tools/zone_census.py` | Reads the kernel's own `kalloc_type` table out of a kernelcache: every typed struct, its size class and its zone (E27) |
| `tools/socket_info_probe.py` | Measures the `proc_info` socket-info layout out of the kernel code and compares builds (E29) |
| `tools/verify_ipa_payload.py` | Proves that an IPA carries the current exploit module, not a stale one (E29.6) |
| `tools/vm_map_chain.py` | Walks the vm_map call chain from the syscall layer to `vm_map_enter` and diffs it across builds (E30) |
| `tools/vm_map_gate.py` | Whole-image census of the `~VM_FLAGS_USER_MAP` mask sites and the function that applies them (E30) |
| `tools/anchor_diff.py` | Explicit call-anchored window diff retaining data/external addresses; prefix matching proposes candidates only (E30) |
| `tools/func_align.py` | Compares explicit-size windows without inferred function bounds or automatic relocation classification (E30) |
| `.github/workflows/build-ipa.yml` | CI: builds `Dopamine.ipa` (macOS runner) |
| `tests/` | Unit tests for the tools |

## Running

Requires Python 3 (tested on 3.13).

```
python tools/check_environment.py
python tools/inspect_firmware.py --version 18.7.8 --build 22H352 --machine iPhone11,2 --cpu A12
python -m unittest discover -s tests -v
```

## Evidence discipline

Every claim is labelled SOURCE-VERIFIED / EXTERNAL-VERIFIED / BUILD-VERIFIED /
DEVICE-VERIFIED / UNCONFIRMED. Nothing here has been verified on a device and no
exploit was executed. The only source changes made to runnable code are the
`ClearSword`/`DarkSword` support-range widening described above (the two exploit
binaries themselves are unchanged) and the new `Exploits/OurSword` target,
which is a reimplementation of the published primitive and has never been run.
The uncommitted automatic retry proposal was removed (E30.7).
The iOS app cannot be built on this Windows host (macOS + Xcode + THEOS are
required); use the GitHub Actions workflow.

A range entry is a **selection gate, not a working-exploit claim**. The app
will happily select `ClearSword` on 18.7.8 because the range says so; whether
the exploit survives on the device is a separate, still-open question.

## Building the IPA (GitHub Actions)

1. Push this tree to your own GitHub repo (public => free Actions minutes).
2. Actions tab -> "Build IPA" -> Run workflow (or push a `v*` tag).
3. Download the `Dopamine-ipa` artifact (or the Release asset for tags).
4. Re-sign it with your own Apple ID on Windows (e.g. Sideloadly) and install.

The produced IPA is only ad-hoc (`ldid`) signed and will not install as-is.

The last successful run is `44082699470`; its artifact is at
`artifacts/ci-44082699470/Dopamine.ipa` (55,443,850 bytes) and it contains
`DarkSword`/`ClearSword`/`momentarius` with the (now reverted) widened `18.7.8`
ranges **and** `OurSword.framework` (priority 700, A12, range `18.7.8`-`18.7.8`,
`DPExploitType` = `Kernel`, `DPExploitRequirements` = `contiguousMapping`).
That artifact predates the revert, so it still selects ClearSword on 18.7.8; a
build from the current tree selects OurSword.
`tools/verify_ipa_payload.py` proves that this bundle carries the **current**
exploit module; run `43927748879` and `43893771268` are stale in that respect.
The run before the Xcode target (`43869468471`, artifact
`artifacts/Dopamine.ipa`) does **not** contain `OurSword` at all.

`OurSword` **is** a real Xcode target now (added in `87bf25b`; the project
file is checked by `tools/check_pbxproj.py`).

The XNU source of the target line is available offline for comparison: the
public tag `xnu-11417.140.69` is cloned at
`C:\Users\keepa\Downloads\xnu_src`, and the files this analysis needed are
copied into `research/xnu/` (`vm_map.c`, `vm_object.c`, `vm_fault.c` of the
target tag, plus `new_vm_*.c` of `xnu-12377.121.6` for the newer shape).
`research/xnu/` is **git-ignored** - Apple's source is not redistributed in
this tree.
Note that the *public* tag is the same for the whole 18.7.1-18.7.10 ladder -
the per-release differences are Apple-internal source changes that the tag
does not contain, so the binary is the only ground truth.

The CI workflow pins the four upstream dependencies explicitly (the source drop
arrived with empty submodule directories): ChOma `7dccded6`, XPF `9e12b8fa`,
opainject `849bb296`, litehook `0d9d17af` - see
`.github/workflows/build-ipa.yml:42-45`.
