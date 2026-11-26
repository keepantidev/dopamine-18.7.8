# Exploit compatibility matrix (Dopamine 3.0.10)

Evidence level: **SOURCE-VERIFIED** from each exploit's `Info.plist` and
`-[DOExploit isSupported]`. Reproduce with:

```
python tools/inspect_firmware.py --version 18.7.8 --build 22H352 \
    --machine iPhone11,2 --cpu A12
```

## Authored rules

| Exploit | Type | Priority | Version range(s) | Devices | Build include/exclude |
| --- | --- | --- | --- | --- | --- |
| ClearSword | Kernel | 895 | 15.0-18.7.1; 26.0-26.0.1 | all | include 23B5044l, 23B5059e, 23B5064e |
| DarkSword | Kernel | 890 | 15.0-18.7.1; 26.0-26.0.1 | all | include 23B5044l, 23B5059e, 23B5064e |
| kfd `landa` | Kernel | 900 | 15.0-15.8.6; 16.0-16.6.1 | all | — |
| kfd `physpuppet` | Kernel | 1000 | 15.0-15.7.3; 16.0-16.3.1 | all | — |
| kfd `smith` | Kernel | 600 | 15.0-15.7.6; 16.0-16.5 | all | include 20G5026e |
| weightBufs | Kernel | 800 | 15.2-15.5 | excludes `arm64` | — |
| multicast_bytecopy | Kernel | 950 | 15.0-15.1.1 | excludes A8, A9, iPad13,6/7/10/11 | include 19C5026i |
| **OurSword** (ours) | Kernel | 700 | **18.7.8** | A12 | — |
| badRecovery | PAC | 1000 | 15.0-15.4.1 | all | include 19F5047e, 19F5057e, 19F5062g |
| momentarius | PPL | 999 | 15.0-26.0.1 | A12, A13 | include 23B5044l, 23B5059e, 23B5064e |
| dmaFail | PPL | 1000 | 15.0-16.5.1 | excludes A15, A16 on build 20F75 | include 20G5026e, 20G5037d, 20G5047d, 20G5058d |
| Titan | PPL | 999 | 16.1-17.3.1 | A14-A17 | include 21E5184i/k, 21E5195e, 21E5200d |

Range endpoints are inclusive. `DPSupportInclude` only matters when the version
is **already outside** every range (e.g. an iOS 26.1 beta build pinned by build
string); `DPSupportExclude` only matters when the version is **inside** a range.

The earlier port added a `18.7.8` range to ClearSword and DarkSword so the app
would report the target as supported.  That claim was **reverted**: both use the
process name as the discovery oracle, and E27 showed that on XNU 11417 the name
cannot sit next to an inpcb (different kalloc zones), so neither can ever find
its target on 18.7.8 - and their search loops never terminate, which hung the
app at "Exploiting Kernel".  Only `OurSword` claims 18.7.8 now; the other two
keep the ranges they were authored with.  18.7.2-18.7.7 stays claimed by
nothing.  18.7.7 and 18.7.8 ship the **same** kernel
(`xnu-11417.140.69.706.9~1`, E17.1).

### Where the kernel-side change actually is (E18)

The XNU build numbers were read out of the kernelcaches themselves, and the
census was run on real function boundaries (`tools/kernel_functions.py` +
`tools/func_census.py`).  Guard counts per translation unit:

| XNU build | iOS | `vm_map.c` | `vm_object.c` | `vm_fault.c` region | `in_pcb.c` | `uipc_socket.c` | `icmp6.c` | `copyio.c` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 11417.140.69.700.6~5 | 18.7.1 (22H31) | 3533 | 1935 | 653 | 1605 | 2557 | 1629 | 489 |
| 11417.140.69.702.20~1 | **18.7.2 (22H124)** | **3536** | **1945** | **670** | 1605 | 2557 | 1629 | 489 |
| 11417.140.69.704.2~1 | 18.7.3 (22H217) | 3536 | 1945 | 671 | - | - | - | - |
| 11417.140.69.706.9~1 | 18.7.8 (22H352) | 3536 | 1945 | 671 | 1605 | 2557 | 1629 | 489 |
| 11417.140.69.706.66~1 | 18.7.10 (22H374) | 3541 | 1949 | 671 | - | - | - | - |

Two readings:

- **The socket half is guard-identical** between 18.7.1 and 18.7.8 - same
  guard counts, same guard *and* compare mnemonic multisets, 0 changed chunks
  in `in_pcb.c`, `uipc_socket.c`, `icmp6.c`, `vm_kern.c`, `kalloc.c`,
  `copyio.c`.  `proc_info` -> `inpcb` -> `inp_icmp6filt` ->
  `setsockopt`/`getsockopt(ICMP6_FILTER)` -> 32-byte kernel r/w is unchanged.
- **The VM half changes in exactly one release: 18.7.2**, and stays in that
  shape through 18.7.8.  `mach_vm_map(VM_FLAGS_FIXED|VM_FLAGS_OVERWRITE)`
  is a `vm_map.c` operation, so this is the release where the primitive's
  VM path gains checks - the same release where the community reports the A12
  break.

The 18.7.x line exists on **A12 only** (iPhone XS/XR: 18.7 ... 18.7.12).
A13 (iPhone 11 / 11 Pro) goes 18.0 ... 18.6.2 and then straight to 26.0, so
no A13 device ever ran 18.7.8 - `OurSword` therefore registers A12 alone
(`DPSupportedDevices`), and the A13 entries that earlier revisions of this
file carried for it were removed on 2026-11-16 after checking the signed
firmware list (api.ipsw.me, iPhone12,1 / iPhone12,3).

### What the 18.7.2 change actually is (E19)

E18 localised the change to the VM subsystem; E19 named it.

| Path of the primitive | 18.7.1 -> 18.7.8 |
| --- | --- |
| `vm_map_enter` (2912 B) | differs only in the `__LINE__` immediates of its asserts (14 lines, 6 hunks) - no mnemonic, no branch changed |
| `vm_map_enter_mem_object` (1456 B) | identical |
| its caller (500 B), the lock wrapper above it (144 B), the other four callers of `vm_map_enter` | identical |
| +-6 KB window around `vm_map_enter_mem_object` (2688 instructions) | 43 differing blocks, every one the same mnemonic with a different immediate (39 assert lines, 3 `ldr` + 1 `str` = data offsets `+0x10`/`+0xa0`), zero control-flow differences |
| `kern_proc.c` (`proc_info` half) | guards 2547 = 2547, compares 1562 = 1562, guard and compare multisets identical, 0 changed functions |
| `vm_fault.c` | **the one change**: two pointer-authentication integrity traps (`brk #0xc472`) added in 18.7.2 and kept afterwards - the big function 11 232 B / 3 traps -> 12 024 B / 5 -> 12 080 B / 5; over the whole TU 12 -> 14 -> 14 traps |

So the map path and the `proc_info` path of the primitive are clean.  The only
measured behavioural change inside the kernelcache on the exploit's paths is
the `vm_fault.c` PAC hardening - and it sits on the **page-fault** path, i.e.
on the path of the physical-mapping half of the technique
(`PurpleGfxMem` -> `mach_make_memory_entry_64` -> `mach_vm_map` and the racing
`pwritev`), not on the socket half, which was execution-verified identical on
all nine attributed kernelcaches (E15/E16).

If the A12 DarkSword break is inside the kernel, it is there.  If it is not in
the kernel, it is in the AGX GPU firmware or the device tree (outside the
kernelcache).  Off-device evidence cannot decide between the two.

### What the 18.7.2 change actually is, after E20

E20 executed the trap and named the fields, and it **corrects the framing
above**: `brk #0xc472` is not a new 18.7.2 hardening - it is XNU's standard
`AUTDA_DIVERSIFIED` failure trap (`osfmk/arm64/machine_routines_asm.h:119-130`),
present at **37 328 sites in 18.7.1** and 37 338 in 18.7.8.

What 18.7.2 added is **two more authenticated reads of `vm_map->pmap`**
inside `vm_fault_internal` (3 traps -> 5).  The discriminator is computable
from public data - clang's `ptrauth_string_discriminator` is SipHash-2-4 with
a constant seed - so the guarded fields are named, not guessed:

| field | discriminator | offset | 18.7.1 sites | 18.7.8 sites |
| --- | --- | --- | --- | --- |
| `vm_map->pmap` | `0x250c` | `0x40` | 178 | **180 (+2)** |
| `task->map` | `0x5ef8` | `0x28` | 119 | 123 (+4) |

Emulated on the kernel's own bytes (`tools/pac_trap_sim.py`), every one of
these sites behaves identically:

| the field holds | result |
| --- | --- |
| `NULL` | continue (`cbz` skips the check) |
| a valid PAC | continue |
| a plain pointer (a kernel write left one) | **`brk #0xc472` -> kernel panic** |
| a PAC for another address | **`brk #0xc472` -> kernel panic** |
| the *parent* pointer corrupted | poisoned pointer -> **data abort -> kernel panic** |

So the 18.7.2 change is a **mechanism, not a mystery**: a kernel write that
lands on `vm_map->pmap` (0x40) or `task->map` (0x28) turns the victim's next
page fault into a kernel panic.  `tools/pac_field_census.py` enumerates all
335 protected field types and 36 823 access sites with their offsets - the
reachability list for any write primitive.

### The whole PAC surface, and our exploit's targets, after E21

E21 replaced the brk-based census with a census over **every**
`autda`/`autdb`/`autia`/`autib` in the kernel (`tools/pac_auth_census.py`),
because the brk sites are only the *fatal* checks.  The two other PAC trap
classes - which E20 had missed - turned out to be irrelevant to struct
fields: `brk #0xc471` (18 625 sites) is LLVM's return-address signature
check, `brk #0xc470` (2 089 sites) authenticates **code** pointers with a
16-bit constant salt.

| | 18.7.1 | 18.7.8 |
| --- | --- | --- |
| authentication sites | 152 791 | 152 810 |
| distinct field offsets | 187 | 187 |
| offset histogram delta | - | `0x0` +11, `0x28` +1, `0x38` -1, `0xd8` +1 |

**The PAC surface of 18.7.8 is field-for-field the PAC surface of 18.7.1.**

OurSword's three kernel writes land nowhere near it:

| write | target | type | PAC-protected? |
| --- | --- | --- | --- |
| `inpcb.inp6_icmp6filt` | `0x148` | `struct icmp6_filter *` (plain pointer) | **no** |
| `inpcb.inp6_cksum` + `inp6_hops` | `0x150` | int + short | **no** (not pointers) |
| `socket.so_usecount` | - | `int` | **no** (a counter) |

- offset `0x150` is authenticated **0** times in the whole kernel;
- offset `0x148` is authenticated **2** times, both in the AOP audio kext;
- `icmp6.c` contains **0** PAC sites - the filter is loaded with a plain
  `ldr x8, [x8, #0x148]` in the shipping `icmp6_ctloutput`;
- `struct icmp6_filter` is `{ u_int32_t icmp6_filt[8]; }` - no pointers in it.

So the socket-corruption primitive is **PAC-safe on 18.7.8**.  The PAC traps
constrain only the later arbitrary-krw stage: a raw write into any of the
187 authenticated offsets poisons the next read of that field.

### The one VM-side change, pinned to 18.7.2 (E22)

E22 attributed the two extra `vm_map->pmap` reads that E19/E21 had measured
and pinned them to a release, with `tools/pmap_auth_sites.py`:

| build | version | reads of `_vm_map.pmap` in the page-fault function | kernel-wide |
| --- | --- | --- | --- |
| `kc_1871` | 18.7.1 (22H31) | **3** | 187 |
| `kc_22H124` | 18.7.2 (22H124) | **5** | 189 |
| `kc_1878_xs` | 18.7.8 (22H352) | **5** | 189 |

The two extra reads are `vm_fault_validate_cs()`'s
`current_task()->map->pmap` and `current_thread()->map->pmap`
(`osfmk/vm/vm_fault.c:3201-3202`), instruction-for-instruction identical in
18.7.2 and 18.7.8.  They are **corruption detectors on the fault path**: they
cannot fire for a legitimate map (the kernel re-signs the field on every
assignment), but a kernel write that lands on `vm_map->pmap` (`0x40`) of the
faulting process's map is fatal at that process's next page fault - silently
corrupted on 18.7.1, a panic from 18.7.2 on.

That is a restriction on the **escalation** stage, not on the primitive
(whose writes never touch that field), and it is the only VM-side behavioural
difference measured between 18.7.1 and 18.7.8.

### The whole chain, emulated (E23)

`tools/oursword_emu.py` models the device (kernel memory, the BSD socket
option path, `proc_info`, the physical OOB window, the 18.7.2+ PAC trap) and
runs `Exploits/OurSword/OurSword.m` against it in the exploit's own order.

| kernel | stages | result |
| --- | --- | --- |
| `kc_1878_xs` (XS, 18.7.8 22H352) | 9/9 | **PASS** |
| `kc_1871` (XS, 18.7.1 22H31) | 9/9 | **PASS** |

The stages are: physical OOB -> `inpcb` located -> `icmp6filt` corrupted ->
`le_prev - 0x20` is the newer list neighbour -> 32-byte kernel read ->
32-byte kernel write -> read the next `inpcb` -> `leak_sockets_forever` ->
kernel base -> the 18.7.2+ `vm_fault_validate_cs()` PAC check.

What this adds to the table above:

- the exploit's two kernel-base constants match the **real 18.7.8 header**
  (`0x100000cfeedfacf` / `0xc00000002` at `0xfffffff007004000`);
- the list geometry the exploit depends on (`le_prev - 0x20` = the newer
  neighbour) is **proved** against XNU's `LIST_INSERT_HEAD`, not assumed;
- the chain writes **no** PAC-protected field, so the 18.7.2 hardening cannot
  fire for it (B7 downgraded for OurSword);
- the harness **can fail**: four injected faults (`--no-oob`, `--fault
  list|gencnt|pac`) are each detected and asserted in
  `tests/test_oursword_emu.py`.

What it does **not** add: the physical-OOB acquisition half and the oracle's
provenance are premises of the model, not results (E23.6).

### Everything outside the kernelcache (E24)

The AGX GPU firmware, the AOP firmware and the device tree of the XS were
compared byte-wise / structurally between 18.7.1 (the build the community
reports as working) and 18.7.8 (the target):

| artefact | changed | what changed |
| --- | --- | --- |
| AGX `armfw_g11p.im4p` | 27 B in `__TEXT`, 0 B in `__DATA` | build date + two 16-byte UUIDs - **no instruction** |
| AOP `aopfw-iphone11aop.RELEASE.im4p` | 71 B | build stamps + build UUID - **no code** |
| `DeviceTree.d321ap.im4p` | 3 properties | baseband `imeisv` (`;` -> `<`), `device-tree-tag`, `time-stamp` |

Every GPU/AGX/IOMMU property, every `MemoryMapReserved-*` region and every
`reg` mapping in the device tree is identical, so the physical memory map the
out-of-bounds window depends on did not change.  `momentarius`'s A12
patchfinder patterns (`"uuid"`, `mrs x8, SCTLR_EL1` at `__TEXT+0x53ad`) sit at
the same offsets in both firmware builds.

Consequence: of the four places a break could hide (kernelcache, AGX, AOP,
device tree), three are provably unchanged and the fourth was already swept TU
by TU (E17).  The runtime physical heap of the target device is the only
remaining unexplored place, and it needs the device run.

### The oracle is gone, and every runtime offset is proven (E26 + E27)

E26 proved every offset the module asks libjailbreak for against the real
22H352 image, instruction by instruction (`tools/verify_runtime_offsets.py`):
`inpcb.pcbinfo` 0x38, `inpcb.socket` 0x40, `socket.so_usecount` 0x254,
`inpcb.list_next` 0x20, `inpcb.list_prev` 0x28, `inpcb.inp_gencnt` 0x78,
`inpcbinfo.ipi_gencnt` 0x58, `inpcb.icmp6filt` 0x148, `inpcbinfo.ipi_zone` 0x68,
`kalloc_type_view.kt_zv.zv_name` 0x10 - each one read out of the kernel's own
instructions or its own `kalloc_type` table, and cross-checked against
libjailbreak's hardcoded table (all nine agree).

E27 removed the last *structural* premise: the shipped `DarkSword` finds its
target socket by scanning the physical window for the **process name**, right
in front of an ICMPv6 checksum marker of an `inpcb`.  That premise is **false
on XNU 11417**, and the image says so:

- the kernel's own type table has `site.struct inpcb` with `kt_size` = **888**,
  which lands in the kalloc size class **1024**;
- it has **no `site.struct proc` view at all** (`struct proc` is not a typed
  allocation - the image carries the legacy `proc_task` zone name instead);
- every size class has its **own** zone (`kalloc_type_zarray[MAX_K_ZONE]`,
  `osfmk/kern/kalloc.c:518`), so an 888-byte `inpcb` and a `proc` can never
  share a kernel heap page - the process name can never sit next to an `inpcb`.

What replaces it is the socket's own fingerprint: a fresh ICMPv6 datagram
socket has `inp->in6p_cksum = -1` and `inp->in6p_hops = -1`
(`bsd/netinet6/icmp6.c:3322-3323`, `icmp6_dgram_attach()`), which is the eight
bytes `0x0000ffffffffffff` at `inpcb+0x150`.  The marker is now **proven from
the kernel binary**, not from a header: the checker finds the
`strh wX,[xR,#0x154]` / `str wX,[xR,#0x150]` pair on the same base and proves
the two `-1` values through the preceding `movz`/`movn` pair.

| what | proof | on 22H352 |
| --- | --- | --- |
| `inpcb.inp6_cksum` = 0x150, `inpcb.inp6_hops` = 0x154 | `tools/verify_runtime_offsets.py`, instruction decode | 3 + 3 sites |
| marker `0x0000ffffffffffff` | the two `-1` immediates the kernel itself stores | proven |
| `inpcb.inp6_icmp6filt` = 0x148 | `icmp6_ctloutput()` | 2 sites |
| zone table, sizes, per-class zones | `tools/zone_census.py` | 6471 typed views |

The module now scans for that fingerprint instead of for the process name, and
verifies the candidate **read-only** (the neighbour's `inp_gencnt`, and the
control `inpcb` derived from `le_prev - list_next`) before a single byte is
written.

#### The same proof, on all twelve kernelcaches

`tools/verify_runtime_offsets.py` was run against every local kernelcache.
All twelve are **Darwin 24.6.0** and every check passes - the offsets, the
`kalloc_type` view, the zone-name walk, and the fresh-socket marker:

| kernelcache | build | Darwin | offsets | marker |
| --- | --- | --- | --- | --- |
| `kc_1871.decompressed` | 22H31 (XS 18.7.1) | 24.6.0 | PASS | PASS |
| `kc_22H31.decompressed` | 22H31 (XR 18.7.1) | 24.6.0 | PASS | PASS |
| `kc_22H124.decompressed` | 22H124 (18.7.2) | 24.6.0 | PASS | PASS |
| `kc_22H217.decompressed` | 22H217 (18.7.3) | 24.6.0 | PASS | PASS |
| `kc_1876.decompressed` | 22H320 (XR 18.7.6) | 24.6.0 | PASS | PASS |
| `kc_1877.decompressed` | 22H340 (XS 18.7.7) | 24.6.0 | PASS | PASS |
| `kc_22H340.decompressed` | 22H340 (XR 18.7.7) | 24.6.0 | PASS | PASS |
| **`kc_1878_xs.decompressed`** | **22H352 (XS 18.7.8 - target)** | 24.6.0 | **PASS** | **PASS** |
| `kc_22H355.decompressed` | 22H355 (18.7.9) | 24.6.0 | PASS | PASS |
| `kc_18710.decompressed` | 22H374 (XS 18.7.10) | 24.6.0 | PASS | PASS |
| `kc_22H384.decompressed` | 22H384 | 24.6.0 | PASS | PASS |
| `kc_22H390.decompressed` | 22H390 | 24.6.0 | PASS | PASS |

Device families for the nine CRC-attributed files come from E16's check against
Apple's own IPSW central directory; the last four are attributed by build
number only.  Raw output: `offset_matrix_e27.json`.

Consequence for the target row: the module's offsets, its scan marker and its
kernel-base walk are **not** what stands between the port and a working
jailbreak on 18.7.8.  The remaining unknown is the physical-OOB acquisition -
a property of the running device, not of the image.

### The leak path, measured out of the code (E29)

The exploit's first stage reads `inp_gencnt` out of the buffer that
`__proc_info(PROC_INFO_CALL_PIDFILEPORTINFO, PROC_PIDFILEPORTSOCKETINFO)`
copies out - `struct socket_fdinfo`.  That path was never covered by the
per-TU census: `proc_info.c`, `socket_info.c` and `kern_fileport.c` carry **no
`__FILE__` anchor** in the stripped kernelcache, so the tooling could not reach
them.  `tools/socket_info_probe.py` reaches them through the call graph and
measures the layout instead of trusting the headers:

| what is measured | how | value (all 14 builds) |
| --- | --- | --- |
| `sizeof(struct socket_fdinfo)` | the `mov w2, #SIZE` of the copyout call in `pid_socketinfo()` | **0x318** |
| offset of `psi` in the buffer | the `add x1, xN, #PSI` in the caller | **0x18** |
| where the gencnt is read from | `ldr xM, [xInp, #0x78]` in `fill_socketinfo()` | **inpcb+0x78** |
| where the gencnt is written to | `str xM, [xSi, #0xf8]` in `fill_socketinfo()` | **socket_info+0xf8** |
| **where the module reads it** | the sum of the three | **buffer+0x110** |
| `pid_socketinfo()` body | relocation-tolerant hash | `91e43617b4dadf4e` in all 14 |

| kernelcache | build | layout | `fill_socketinfo` hash |
| --- | --- | --- | --- |
| `kc_1871.decompressed` | 22H31 (XS 18.7.1) | unchanged | `883465de1574a6ac` |
| `kc_22H31.decompressed` | 22H31 (XR 18.7.1) | unchanged | `883465de1574a6ac` |
| `kc_1876.decompressed` | 22H320 (XR 18.7.6) | unchanged | `883465de1574a6ac` |
| `kc_22H124.decompressed` | 22H124 (18.7.2) | unchanged | `883465de1574a6ac` |
| `kc_1877.decompressed` | 22H340 (XS 18.7.7) | unchanged | `883465de1574a6ac` |
| `kc_22H217.decompressed` | 22H217 (18.7.3) | unchanged | `883465de1574a6ac` |
| `kc_22H340.decompressed` | 22H340 (XR 18.7.7) | unchanged | `883465de1574a6ac` |
| `kc_22H355.decompressed` | 22H355 (18.7.9) | unchanged | `883465de1574a6ac` |
| **`kc_1878_xs.decompressed`** | **22H352 (XS 18.7.8 - target)** | **unchanged** | **`883465de1574a6ac`** |
| `kc_22H384.decompressed` | 22H384 | unchanged | `5a894f8aa68c846c` |
| `kc_22H390.decompressed` | 22H390 | unchanged | `5a894f8aa68c846c` |
| `kc_18710.decompressed` | 22H374 (XS 18.7.10) | unchanged | `5a894f8aa68c846c` |
| `kc_1878.bin.decompressed` | 22H352 (XR 18.7.8) | unchanged | `883465de1574a6ac` |
| `kc_18710.bin.decompressed` | 22H374 (XR 18.7.10) | unchanged | `5a894f8aa68c846c` |

The two `fill_socketinfo` hashes differ by **four instructions**:
`ldr x1, [x21, #0xa98]` became `ldr x1, [x21, #0xae8]` - a global that moved
`0x50` bytes inside `__DATA_CONST`.  All 285 instructions, including the
gencnt copy, are otherwise identical, and the change lands **after** the
target (between 22H355 and 22H384).  Between 18.7.1 and 18.7.8 the whole leak
path is byte-identical.

**Apple's own patch boundary agrees.**  The DarkSword CVEs are public:
CVE-2025-43510 ("memory management vulnerability in the iOS kernel") and
CVE-2025-43520 ("memory corruption vulnerability in the iOS kernel - a
kernel-mode race condition in XNU's virtual filesystem, exploited to build
physical and virtual memory read/write primitives"), both patched in **iOS
18.7.2 and 26.1**.  That is the same boundary E18/E22 measured from the
binaries (the VM path), and E29 shows the **fileport / `proc_info` entry was
not part of the patch**.

### The IPA carries the current module (E29.6)

`tools/verify_ipa_payload.py` compares the bundle against the source:

| artifact | `OurSword.framework/OurSword` | verdict |
| --- | --- | --- |
| `artifacts/ci-43893771268/Dopamine.ipa` | 94 608 B | STALE (pre-E27 oracle, `reverse_memmem`) |
| `artifacts/ci-43927748879/Dopamine.ipa` | 94 608 B | STALE (pre-E27 oracle, `reverse_memmem`) |
| `artifacts/ci-44082699470/Dopamine.ipa` | 94 400 B | **MATCHES SOURCE** |

## Target: iPhone XS (A12, arm64e), iOS 18.7.8 (22H352)

| Type | Available? | Selected |
| --- | --- | --- |
| Kernel | YES | OurSword (prio 700, A12, range `18.7.8..18.7.8`) - the only kernel exploit that claims 18.7.8. ClearSword 895 and DarkSword 890 keep their authored `15.0-18.7.1` / `26.0-26.0.1` ranges and no longer match |
| PAC | n/a | not required (arm64e, iOS >= 15.2) |
| PPL | YES | momentarius (range `15.0-26.0.1`, A12 supported) - the only PPL bypass in this tree that covers 18.7.8 (dmaFail ends at 16.5.1, Titan is A14+ only) |

`DOEnvironmentManager isSupported` = **YES**. The XNU side of the DarkSword
technique is **BINARY-VERIFIED** on 22H352: every offset the technique touches
(`socket.so_usecount`=0x254 / `inpcb.icmp6filt`=0x148 / `inpcb.inp6_cksum`=0x150 /
`inpcb.inp_gencnt`=0x78 / `vm_map.flags`=0xD8 / `vm_map_entry.flags`=0x48) is
re-verified individually on 22H352, and the whole image was swept
instruction-by-instruction against 18.7.1 (E17): all 427 translation units,
the PPL text and the kexts differ only by *struct-field* shifts, never by a
changed decision, branch or check **in the exploit's own path**. The
`setsockopt`/`getsockopt` half is additionally **EXECUTION-VERIFIED**
(`tools/exploit_dryrun.py`, E15): the kernel's own handler bytes were emulated
on the 18.7.8 XS kernelcache and the 32-byte GET/SET copy, EINVAL, EMSGSIZE,
the RFC 3542 zero-length clear and the 32-byte clamp all behave as the exploit
expects. What is still unproven is the physical-OOB half, the GPU-resident
patchfinder of `momentarius` and any actual execution on hardware.

**The app's own gate (E18.5).**  Upstream `momentarius/Info.plist` is priority
999, devices A12/A13, range **15.0-26.0.1** - it already covers 18.7.8
numerically, and our copy matches upstream byte for byte.  Upstream still
says `Unsupported` on 18.7.8 because `DOEnvironmentManager.isSupported`
(`DOEnvironmentManager.m:778-792`) requires at least one **kernel** exploit for
the device/version - the PPL bypass alone is not enough.  So the PPL stage of
the jailbreak is already covered upstream; the open problem is exactly the
kernel stage.

**18.7.8 ships the same kernel as 18.7.7** (both
`xnu-11417.140.69.706.9~1`, E17.1). Staying on 18.7.8 therefore buys no
kernel-side advantage over 18.7.7, and the community's "A12 DarkSword broken
in 18.7.2-18.7.7" report applies to 18.7.8 verbatim. E17.8's "the kernelcache
carries no behavioural mitigation" holds for the **socket** path, and E18
narrows the search for the rest: the **VM** path (`vm_map.c`, `vm_object.c`,
`vm_fault.c`) does gain checks, in exactly 18.7.2. The AGX GPU firmware's
physical heap behaviour, the device tree and the exploit's own physical-layout
assumptions remain outside the image and unmeasured.

### The `mach_vm_map` flags gate: attribution, not equivalence (E30)

The `vm_user.c` / `mach_vm.c` strings are absent in both builds, so the
`__FILE__`-based census missed this path. E30 identifies the flags gate
through the indexed call graph, with these limits:

- The historical 26-row mapping contains 25 **normalized matches, not byte
  identity**. Normalization folds external branch targets and ADRP-related
  operands. XS chain counts of 26 (18.7.8) versus 27 (18.7.1) are an index
  artifact, not behavioral evidence.
- Gate windows A `0xfffffff007e6d494` (18.7.8) / B `0xfffffff007e69494`
  (18.7.1), **1972 bytes each**, retain **493 instructions**. Making only
  internal branch targets relative while retaining external/data addresses
  yields **44 differing normalized lines**: 21 `adrp`, 20 `bl`, 1 `b`,
  2 `ldr`. At `+0x158` / `+0x160`, `ldr` offsets B `0x638` / `0x640`
  become A `0x6d8` / `0x6e0`. The mask `and` and following `stlr` are
  unchanged; the earlier exact hash match was folded only.
- Exact-immediate recount confirms **46 sites per XS image** (`and` 42,
  `ands` 1, `tst` 2, `eor` 1). The old 49-site count incorrectly included
  longer constants sharing the textual prefix. Equal counts cannot exclude
  mitigation: new checks may reuse constants or register operands.
- The tool reports **352 indexed callees**, five failing normalized match.
  A skeleton match does not prove absence of new behavior. The large span
  A `0xfffffff009faea20` / B `0xfffffff009fa6990` is truncated at 4156
  bytes. A's first `retab` is at `0xfffffff009fb0a08` (8188 bytes through
  it), with code continuing afterward. The historical "114 changes, all
  relocation-related" claim lacks reproducible verified bounds and is
  withdrawn as a whole-function conclusion; E30.6 preserves its provenance.
- The **116-byte** helper A `0xfffffff008346788` / B `0xfffffff008341940`
  is confirmed: exactly byte offsets **80 and 81** differ, both in `bl`
  displacement.

`anchor_diff` now uses explicit file-backed windows and retains external/data
addresses; prefix candidates are heuristic, not proof. `func_align` requires
explicit `--size`, without stopping at the first `ret` or auto-classifying
differences. Gate attribution is established; binary equivalence, absence of
mitigation, and hardware viability on XS 18.7.8 are **not established**.

### Exploit selection: unsafe fallback proposal removed (E30.7)

The uncommitted cross-exploit fallback was removed from the app, not shipped
or exercised by a user/device run. Selection remains **one module per attempt;
no retry after a `run` error**. `DOExploit.run` promises no rollback:
ClearSword `socket.c:197-235` can return `KERN_FAILURE` after pointer
corruption, and `deinit` is a no-op. Failure does not mean clean kernel state.

No support changes are made now. Stopping a diagnostic before bootstrap does
not guarantee no kernel/device risk; this offline audit does not recommend
immediate phone testing.

### Emulated ICMP6_FILTER handler, all nine attributed kernelcaches (E15 + E16)

Every row is CRC32-verified against Apple's own IPSW central directory (E16.1),
so the build and the device family are facts, not guesses.

| Kernelcache | Device | Build | Handler | Result |
| --- | --- | --- | --- | --- |
| `kc_1878_xs.decompressed` | XS (A12) | **18.7.8 22H352** | `0xfffffff00822c2a8` | PASS (7/7) |
| `kc_1871.decompressed` | XS (A12) | 18.7.1 22H31 | `0xfffffff008227470` | PASS (7/7) |
| `kc_1877.decompressed` | XS (A12) | 18.7.7 22H340 | `0xfffffff00822c2a8` | PASS (7/7) |
| `kc_18710.decompressed` | XS (A12) | 18.7.10 22H374 | `0xfffffff00822ccbc` | PASS (7/7) |
| `kc_1878.bin.decompressed` | XR (A12) | 18.7.8 22H352 | `0xfffffff0082682a8` | PASS (7/7) |
| `kc_22H31.decompressed` | XR (A12) | 18.7.1 22H31 | `0xfffffff008263470` | PASS (7/7) |
| `kc_1876.decompressed` | XR (A12) | 18.7.6 22H320 | `0xfffffff008267ef4` | PASS (7/7) |
| `kc_22H340.decompressed` | XR (A12) | 18.7.7 22H340 | `0xfffffff0082682a8` | PASS (7/7) |
| `kc_18710.bin.decompressed` | XR (A12) | 18.7.10 22H374 | `0xfffffff008268cbc` | PASS (7/7) |

Corrections against the previous revision of this file: `kc_22H340.decompressed`
is XR **18.7.7 (22H340)**, not 18.7.6; `kc_1878.bin.decompressed` is XR
**18.7.8 on an A12 (iPhone11,2)**, not A13; `kc_1876.bin` is the XR 18.7.6 blob
(it never matched the XS 18.7.6 member).


## Reference: same device on iOS 18.7.1 (22H31)

| Type | Available? | Selected |
| --- | --- | --- |
| Kernel | YES | ClearSword (prio 895 > DarkSword 890) |
| PAC | n/a | not required |
| PPL | YES | momentarius |

`isSupported` = **YES**. This is the nearest authored-supported A12 firmware, one
point release below the target.
