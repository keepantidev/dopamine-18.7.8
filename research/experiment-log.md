# Experiment log

Chronological record. Evidence levels: SOURCE-VERIFIED (read from this tree),
EXTERNAL-VERIFIED (public references), BUILD-VERIFIED, DEVICE-VERIFIED,
UNCONFIRMED.

## E1 - Checkout / host inventory

- Confirmed the extracted source at
  `C:\Users\keepa\Downloads\Dopamine-3.0.10\Dopamine-3.0.10` (no `.git`).
- Host: Windows 11, Python 3.13.15, Node v24.18.0. No `git`/`make`/`clang`/
  `xcodebuild`/`ldid`. -> SOURCE-VERIFIED via `tools/check_environment.py`.
- Upstream version `3.0.10` -> SOURCE-VERIFIED (`project.pbxproj:3108`).
- Submodule URLs -> SOURCE-VERIFIED (`.gitmodules`); pinned revisions
  UNCONFIRMED.

## E2 - Exploit selection logic

- Read `DOExploit.m:67` (`isSupported`), `DOExploitManager.m` (priority
  selection), `DOEnvironmentManager.m:216-264,763-795` (arm64e / PAC / PPL /
  isSupported / versionSupportString).
- Read every `Exploits/*/Info.plist`. -> SOURCE-VERIFIED
- Ported the logic to `tools/inspect_firmware.py`.

## E3 - Jailbreak pipeline

- Read `DOJailbreaker.m` end-to-end, including `runWithError:`, `doExploitation`,
  `buildPhysRWPrimitive`, `elevatePrivileges`, `injectLaunchdHook`,
  `contiguousMapping*`. -> SOURCE-VERIFIED
- Documented in `research/upstream-architecture.md`.

## E4 - Target firmware identity

- iOS 18.7.8 = build **22H352**, released 2026-04-22, A12 devices included.
  -> EXTERNAL-VERIFIED (Wikipedia iOS 18, AppleDB, ipsw.me, theapplewiki).
- Darwin kernel version for 22H352 -> UNCONFIRMED (not published; needs
  kernelcache).

## E5 - Compatibility computation (key result)

Command:

```
python tools/inspect_firmware.py --version 18.7.8 --build 22H352 --machine iPhone11,2 --cpu A12
```

Result:

- Kernel exploits available: **0**
- PPL: momentarius available
- Requirements: PAC not required, PPL required
- `isSupported = NO` — **"Missing: Kernel exploit"**

-> SOURCE-VERIFIED port of upstream logic; see `research/blockers.md` B1.

## E6 - Unit tests

`python -m unittest discover -s tests -v` -> **24 passed** (was 18 before E7/E8);
**29 passed** after E9; **42 passed** after E10; **50 passed** after E11;
**57 passed** after E11 alignment metrics.

Covered: version comparison ordering; upstream exploits do not cover 18.7.8;
momentarius PPL at 18.7.8; 18.7.1 (22H31) A12 supported with ClearSword/DarkSword;
kfd `landa` at 16.5; dmaFail include/exclude by device+build; weightBufs arm64
exclusion; PAC/PPL requirement rules; `check_environment` repo-layout checks; and
OurSword registration (type/priority/requirements, A12/A13 gating, range start,
not preferred over ClearSword at 18.7.1). See E9 for the OurSword conformance
tests added afterwards.

## E7 - Our own exploit: technique study

- Read the in-tree reference implementations end to end:
  `Exploits/ClearSword/exploit/{common.h,phys_oob.c,free_thread.c,surface.c,
  socket.c,krw.c,poc.c,utils.c}` and `Exploits/DarkSword/DarkSword.m`.
  -> SOURCE-VERIFIED
- Technique: physical OOB via a `pwritev`/`preadv` vs
  `mach_vm_map(VM_FLAGS_OVERWRITE)` race on a PurpleGfxMem-contiguous IOSurface,
  used to find an ICMPv6 socket's `inpcb` and corrupt its `inp6_icmp6filt`
  pointer, giving 32-byte arbitrary kernel r/w through `setsockopt`/`getsockopt
  (IPPROTO_ICMPV6, ICMP6_FILTER)`.
- Confirmed the framework contract: `exploit_init`/`exploit_deinit`,
  `gPrimitives.kreadbuf`/`kwritebuf`, `gSystemInfo.kernelConstant.slide`,
  `gPrimitives.krwMinSafeReadSize = 0x20`.
- Verified all struct offsets used are provided by XPF `koffsetof`
  (`inpcb.list_next/list_prev/pcbinfo/socket/icmp6filt`, `inpcbinfo.ipi_zone`,
  `kalloc_type_view.kt_zv_zv_name`, `socket.usecount/proto`, `protosw.input`).

## E8 - OurSword module authored

- Wrote `Application/Dopamine/Exploits/OurSword/OurSword.m` (single-file,
  original), `Info.plist` (Kernel, priority 700, A12/A13, `18.7.2-18.7.8`,
  requirement `contiguousMapping`), and `README.md`.
- Re-ran `tools/inspect_firmware.py --version 18.7.8 --build 22H352
  --machine iPhone11,2 --cpu A12`: Kernel available=1, preferred=OurSword,
  PPL=momentarius, `isSupported = YES`.
- **Level: SOURCE-VERIFIED registration only.** The exploit body is
  `UNCONFIRMED` (not built, not run, offsets `0x78`/`0x110` assumed). Not
  DEVICE-VERIFIED; no working claim is made.

## E9 - OurSword static conformance + robustness

- Cross-checked `OurSword.m` against the shipped references
  (`ClearSword/exploit/{socket.c,krw.c,phys_oob.c,free_thread.c,poc.c}` and
  `DarkSword.m`). The two non-`koffsetof` offsets are **not** invented:
  `0x78` (`inp_gencnt`) and `0x110` (proc_info socket-info) are byte-for-byte
  identical to both references, and the `list_prev - list_next` adjacent-inpcb
  derivation matches `DarkSword.m`. -> SOURCE-VERIFIED parity.
- Wrote `tools/verify_oursword.py`: 44 static checks (primitive constants,
  every `koffsetof` field exists in `info.h`, `inpcb.inp_gencnt` absent from
  `info.h` justifying the pin, reference parity for `0x78`/`0x110`, exploit
  contract exports, primitive publication, Info.plist registration). -> CONFORMANT.
- Wrote `tests/test_verify_oursword.py` including negative tests proving the
  verifier is not vacuous (a wrong constant / bad `koffsetof` field fails).
- Hardened `OurSword.m` best-effort paths: check `fileport_makeport` and
  `fileport_makefd` return values, and guard the `controlSocketIdx + 1` rw
  socket lookup (was an unchecked out-of-range read in the reference shape).
- Full suite: `python -m unittest discover -s tests` -> **29 passed**.
- **Level: SOURCE-VERIFIED static conformance only.** Body still `UNCONFIRMED`
  (not built/run); no DEVICE-VERIFIED claim.

## E10 - Target kernelcache extracted and identified

- Source: user-supplied `iPhone11,2,iPhone11,4,iPhone11,6_18.7.8_22H352_Restore.zip`
  (8,848,357,744 bytes). sha256
  `917e844fc9e54c52ef972a9e99bb6ff44cdd16ef95d765af79dfc9229d676894`
  matches the Apple CDN metadata. -> INTEGRITY-VERIFIED.
- Wrote `tools/analyze_ipsw.py` (read-only IPSW/kernelcache inspector) and
  `tests/test_analyze_ipsw.py` (13 tests). Full suite -> **42 passed**.
- Extracted `kernelcache.release.iphone11` (18,950,071 bytes): DER wrapper
  `SEQUENCE { IA5 "IM4P", IA5 "krnl", IA5 "KernelManagement_host-463.100.7",
  OCTET STRING }`, payload magic `bvx2` (LZFSE); decompressed = 58,114,048 bytes.
- Mach-O: `MH_FILESET`, arm64e (`cputype 0x100000c`, subtype 2), 241 load
  commands, **stripped** (no `LC_SYMTAB`), 230 `LC_FILESET_ENTRY`
  (kernel + 229 kexts).
- **Darwin 24.6.0**, `root:xnu-11417.140.69.706.9~1/RELEASE_ARM64_T8020`
  (T8020 = A12). -> EXTRACTED-VERIFIED.
- Consequence: the target's XNU is identified, but because the kernelcache is
  stripped, the ClearSword/DarkSword struct offsets (`0x78`/`0x110`) still cannot
  be re-validated for 22H352 without disassembly-level analysis. Firmware
  analysis remains **observational**; no primitive presence claim is made.

## E11 - Reference kernel (18.7.1) fetched and diffed against target

- Wrote `tools/fetch_kernelcache.py` (HTTP-Range extraction of the ~19 MB
  kernelcache from an ~8.8 GB IPSW, no full download) and validated it locally
  and against the live Apple CDN. Also added `analyze_ipsw.py --raw` and
  `tests/test_*`; suite -> **50 passed**.
- Reference kernel `18.7.1 (22H31)`, XNU **11417.140.69.700.6~5**, Darwin 24.6.0,
  decompressed 58,064,896 bytes (sha256 `219700ae...8d93cf5`).
- Target `18.7.8 (22H352)`, XNU **11417.140.69.706.9~1**, Darwin 24.6.0,
  decompressed 58,114,048 bytes (sha256 `1d5e7908...59e718e9`).
  Same Darwin 24.6.0 / same XNU major.minor.patch; only the final rebuild id
  differs. -> EXTRACTED-VERIFIED.
- Wrote `tools/diff_kernels.py` (structural, per-segment; full report saved to
  `research/kernel-diff-22H31-vs-22H352.txt`). Metrics (A=22H31, B=22H352):

  | segment | A bytes | B bytes | same-16B-chunks | containment A->B | aligned@shift | aligned same |
  | --- | --- | --- | --- | --- | --- | --- |
  | __TEXT | 0x8000 | 0x8000 | 1684/2048 | 0.540 | 0x0 | 1684/2048 (82%) |
  | __PRELINK_TEXT | 0x980000 | 0x984000 | 8615/622592 | 0.827 | 0x4000 | 225010/622592 (36%) |
  | __DATA_CONST | 0x4b4000 | 0x4b4000 | 75083/308224 | 0.026 | 0x0 | 75083/308224 (24%) |
  | __TEXT_EXEC | 0x234c000 | 0x2350000 | 35634/2313216 | 0.518 | 0x4040 | 614432/2313212 (27%) |
  | __DATA | 0x324000 | 0x324000 | 196040/205824 | 0.908 | 0x0 | 196040/205824 (95%) |
  | __LINKEDIT | 0xa8000 | 0xa8000 | 34408/43008 | 0.718 | 0x0 | 34408/43008 (80%) |

- Interpretation (honest, observation-level):
  - **Kernel data is essentially stable** (`__DATA` 99% byte-identical, 95% of
    16B chunks equal at shift 0; `__DATA_CONST` 80% byte-identical with only
    scattered sub-chunk patches (pointers/relocations), no shift). This
    *supports* (does not prove) that XPF struct offsets and OurSword's pinned
    `0x78`/`0x110` remain valid on 22H352.
  - **Kernel code differs materially**: `__TEXT_EXEC` finds only ~52% of its
    16B fragments anywhere in the other kernel, and a single-dominant-shift
    alignment (0x4040) explains only ~27% positional chunk agreement. This is
    NOT a "few patches at shifted offsets" picture; the executable code was
    reworked between 18.7.1 and 18.7.8. Bug/PPL-primitive survivability on
    22H352 is therefore **not established** by static comparison. Same class
    of result for kexts (`__PRELINK_TEXT`: content largely present but
    re-ordered/re-built). -> EXTRACTED-VERIFIED observation; impact
    UNCONFIRMED.

## E12 - XPF offset sourcing (no per-build struct offsets exist)

- Read `BaseBin/libjailbreak/src/info.c` end to end. XPF sets struct offsets at
  runtime from `uname` release/darwin version gates (e.g. `>= 24.0.0`,
  `>= 24.4.0`, `>= 25.0.0`, `>= 25.4.0` ...). **No path keys on iOS build
  number**; all of iOS 18.x (Darwin 24.x) uses the SAME fixed offset set:
  `inpcb.icmp6filt=0x148`, `inpcb.chksum=0x150`, `socket.proto=0x20`,
  `socket.usecount=0x254`, `vm_map.flags=0xD8`, `task...=0x588+jitbox`, etc.
- Consequence: XPF's design assumes struct layout is identical across every
  iOS 18.x point release (18.7.1 -> 18.7.8). OurSword's non-`koffsetof` pins
  (`0x78` `inp_gencnt`, `0x110` proc_info) operate under the same assumption,
  now *supported* by the `__DATA`/`__DATA_CONST` stability measured in E11.
  This remains an assumption, not device-verified truth. -> SOURCE-VERIFIED.

## E13 - Port action: range widening + CI build (user-approved)

- User chose "build IPA via GitHub Actions" (accepting the boot-loop risk on the
  daily iPhone XS). Exploit selection mechanism re-confirmed from source:
  `DOExploitManager` scans `Dopamine.app/Frameworks/*/Info.plist`
  (`DPExploitType` / `DPExploitFlavors`), `DOExploit.run` dlopens the framework
  and calls `exploit_init(flavor)`. The only functional iOS-version gate is
  `DPSupportedRanges` inside each exploit's Info.plist.
- Change made (runnable code, minimal): `ClearSword` and `DarkSword`
  `DPSupportedRanges` first entry `End` `18.7.1` -> `18.7.8`. Cosmetic
  `versionSupportString` in `DOEnvironmentManager.m` / `tools/inspect_firmware.py`
  updated to match. Exploit binaries themselves are unchanged; `OurSword` was
  NOT wired into the Xcode project (it is an unverified re-implementation of the
  same technique and adds pbxproj risk for no benefit while `ClearSword`/`DarkSword`
  already ship).
- Post-change selection at 18.7.8/A12: available kernel exploits =
  {ClearSword (895), DarkSword (890), OurSword (700)}; preferred = **ClearSword**;
  PPL = momentarius; `environment_is_supported` = YES.
- Added `.github/workflows/build-ipa.yml` (macos-latest, theos + Procursus +
  trustcache + libarchive + bootstraps, `gmake NIGHTLY=1`) producing
  `Application/Dopamine.ipa` as an artifact and, on `v*` tags, a Release asset.
  The IPA is ad-hoc-signed only and must be re-signed (e.g. Sideloadly, free
  Apple ID) before installing.
- Tests updated to the new expectation; suite -> **57 passed**.
- Honesty: coverage/selection is BUILD-VERIFIED only in the sense that the
  gating logic now accepts 18.7.8; whether ClearSword/DarkSword actually achieve
  kernel r/w on 22H352 remains UNCONFIRMED (see E11).

## Not done (explicitly)

- No exploit has been run, on device or otherwise.
- No kernel offsets were guessed or hardcoded in upstream files; OurSword's two
  non-`koffsetof` offsets are pinned to the shipped ClearSword/DarkSword values
  (enforced by `tools/verify_oursword.py`) and flagged as not device-verified in
  its README.
- No attempt was made to build the iOS app (impossible on this host).
- No upstream support ranges were widened.
- No disassembly-level verification was performed on whether the vulnerable
  kernel code paths survive on 22H352; E11 shows the executable region is not
  byte-stable between 18.7.1 and 18.7.8, so kernel-exploit viability on
  18.7.8 remains UNCONFIRMED.
- No on-device testing at all (the user's iPhone XS on 18.7.8 is their daily
  phone; a boot-loop would be unrecoverable without a computer restoring it).
