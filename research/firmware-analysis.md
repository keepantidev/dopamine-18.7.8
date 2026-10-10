# Target firmware analysis

## Target

| Field | Value | Evidence |
| --- | --- | --- |
| Device | iPhone XS (`iPhone11,2`), SoC A12 Bionic | device id |
| CPU family | `CPUFAMILY_ARM_VORTEX_TEMPEST` -> `A12` | `DOExploit.m:92` |
| Architecture | arm64e (pointer authentication) | `isArm64e` = yes for A12 |
| iOS version | 18.7.8 | target |
| iOS build | **22H352** | EXTERNAL-VERIFIED (Wikipedia/AppleDB/ipsw.me/theapplewiki) |
| Release date | 2026-04-22 | EXTERNAL-VERIFIED |
| Darwin kernel version | **24.6.0** (XNU `11417.140.69.706.9~1`) | EXTRACTED-VERIFIED below |
| Kernelcache compression | LZFSE (`bvx2`) | EXTRACTED-VERIFIED below |
| Kernelcache format | Mach-O `MH_FILESET` (12), arm64e (`cputype 0x100000c`, sub 2), 230 fileset entries | EXTRACTED-VERIFIED below |

### Kernelcache extraction (done)

Source IPSW: `iPhone11,2,iPhone11,4,iPhone11,6_18.7.8_22H352_Restore.ipsw`
(8,848,357,744 bytes, sha256 `917e844f...9d676894`, matches Apple CDN metadata).
Zip member `kernelcache.release.iphone11` = 18,950,071 bytes.

Container is a DER wrapper (not the bare `IM4P`-magic file):

```
SEQUENCE (len 0x012127b1)
  IA5String "IM4P"
  IA5String "krnl"
  IA5String "KernelManagement_host-463.100.7"
  OCTET STRING (len 0x012126b7)   <- payload begins with b"bvx2" (LZFSE stream)
```

Decoded with the `lzfse` PyPI module (builds on Windows x64):

```
payload           18,950,014 bytes (LZFSE)
decompressed      58,114,048 bytes
Mach-O magic      0xfeedfacf (LE 0xcffaedfe), filetype 12 (MH_FILESET), arm64e
Darwin            "Darwin Kernel Version 24.6.0: Wed Mar  4 22:11:45 PST 2026;
                   root:xnu-11417.140.69.706.9~1/RELEASE_ARM64..."
segments (top)    __TEXT __PRELINK_TEXT __DATA_CONST __TEXT_EXEC
                  __PRELINK_INFO __DATA __LINKEDIT
load commands     7x LC_SEGMENT_64, LC_UUID, 230x LC_FILESET_ENTRY (0x80000035)
```

The kernelcache is **stripped** (no `LC_SYMTAB`), so XPF/libjailbreak struct
offsets (e.g. `inpcb.inp_gencnt` = `0x78`) cannot be read out of the binary
by name; validating them for 22H352 requires disassembly-level analysis, which
has **not** been performed.

Reproduce: `python tools/analyze_ipsw.py "<IPSW path>"` or
`python tools/analyze_ipsw.py --raw <kernelcache.im4p>`.

### Reference kernel 18.7.1 (22H31) and target diff

Fetched via HTTP Range (no full IPSW download, `tools/fetch_kernelcache.py`):

| Build | XNU | Darwin | decompressed | sha256 |
| --- | --- | --- | --- | --- |
| 22H31 (18.7.1) | `11417.140.69.700.6~5` | 24.6.0 | 58,064,896 | `219700ae...8d93cf5` |
| 22H352 (18.7.8) | `11417.140.69.706.9~1` | 24.6.0 | 58,114,048 | `1d5e7908...59e718e9` |

Same Darwin 24.6.0 and same XNU major/minor/patch; only the final rebuild id
differs. Structural diff (`tools/diff_kernels.py`, full output in
`research/kernel-diff-22H31-vs-22H352.txt`): kernel **data** is stable
(`__DATA` 99% byte-identical / 95% chunk-aligned; `__DATA_CONST` 80%
byte-identical with only scattered pointer patches), but kernel **code**
(`__TEXT_EXEC`) is not: only ~52% of 16 B fragments recur anywhere, and even
after dominant-shift alignment (0x4040) only ~27% of positions agree. The
executable kernel is materially reworked between 18.7.1 and 18.7.8; this is
consistent with data/layout stability (offsets likely hold, E12) but leaves
bug/primitive survivability UNCONFIRMED (E11).

## Relevant iOS 18.7.x builds (A12-capable, iPhone XS/XR family)

| Version | Build | Release | Notes |
| --- | --- | --- | --- |
| 18.7 | 22H20 | 2025-09-15 | OTA for newer devices; IPSW for XR/XS |
| 18.7.1 | 22H31 | 2025-09-29 | **nearest authored-supported A12 firmware** |
| 18.7.2 | 22H124 | 2025-11-05 | |
| 18.7.3 | 22H217 | 2025-12-12 | |
| 18.7.4 | 22H218 | 2026-01-26 | XR/XS only |
| 18.7.5 | 22H311 | 2026-02-11 | |
| 18.7.6 | 22H320 | 2026-03-04 | |
| 18.7.7 | 22H333 | 2026-03-24 | |
| 18.7.7 | 22H340 | 2026-04-01 | OTA only for newer devices |
| **18.7.8** | **22H352** | **2026-04-22** | **target** |
| 18.7.9 | 22H355 | 2026-05-11 | XR/XS only (after target) |
| 18.7.10 | 22H374 | 2026-08-17 | latest, XR/XS |

(All EXTERNAL-VERIFIED.)

## Detection surface used by Dopamine for the target

- Version string: `MGCopyAnswer("ProductVersion")` -> `18.7.8`
  (`DOEnvironmentManager.m:326`).
- Build string: `sysctlbyname("kern.osversion")` -> `22H352`
  (`DOExploit.m:114`).
- CPU: `sysctlbyname("hw.cpufamily")` -> A12 (`DOExploit.m:74`).
- Architecture: `sysctlbyname("hw.cpusubtype")` == `CPU_SUBTYPE_ARM64E`
  (`DOEnvironmentManager.m:216`).

None of the kernel-exploit `DPSupportedRanges` include `18.7.8`, and no include
set lists build `22H352`; therefore the runtime selector rejects every kernel
exploit on this target. See `compatibility-matrix.md`.

## Security-content note

Apple's published security notes for 18.7.8 describe only general "bug fixes and
security updates"; the surfaced CVE list for the 18.7.x line does not document a
kernel memory-corruption fix that would obviously break the DarkSword/ClearSword
primitive between 18.7.1 and 18.7.8. This is **not** evidence that the bug
survives on 22H352 — the authored support data simply stops at 18.7.1, and the
underlying kernel offsets/structures for 22H352 have not been validated.
