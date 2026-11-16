# Dopamine port workspace - A12 / iOS 18.7.8

This workspace contains a **read-only source analysis and tooling** effort toward
porting Dopamine (upstream `3.0.10`) to the iPhone XS (Apple A12, arm64e) on
**iOS 18.7.8 (build 22H352)**.

The upstream `README.md` is left untouched. This file documents the port work.

## Headline finding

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
4. **Port action**: `ClearSword` and `DarkSword` `DPSupportedRanges` were widened
   from `15.0-18.7.1` to `15.0-18.7.8`, so the app now treats 18.7.8 as
   supported and selects `ClearSword` (prio 895). A GitHub Actions workflow
   (`.github/workflows/build-ipa.yml`) builds the IPA; run `43869468471`
   produced `artifacts/Dopamine.ipa`.

**A correction to the premise (E18.5).**  Upstream's `momentarius` PPL bypass
already covers 18.7.8 (range `15.0-26.0.1`, devices A12/A13).  Upstream says
`Unsupported` on 18.7.8 only because `DOEnvironmentManager.isSupported`
requires a **kernel** exploit (`DOEnvironmentManager.m:778-792`).  So the PPL
stage is covered; the open problem is exactly the kernel stage, and it has to
survive - or avoid - the 18.7.2 VM change.

**This does not prove the exploit works on 22H352** - what is left is
*outside* the kernelcache: the AGX GPU firmware's physical heap behaviour, the
device tree, the exploit's own physical-layout assumptions, or a failure that
is not in the kernel primitive at all. 18.7.8 also ships the **same** kernel as
18.7.7 (`xnu-11417.140.69.706.9~1`), so staying on 18.7.8 buys no kernel-side
advantage over the window the community reports as broken. Device-level
viability stays UNCONFIRMED until built and run on a device you own. See
`research/experiment-log.md` (E11-E18).

## What is here

| Path | Purpose |
| --- | --- |
| `research/upstream-architecture.md` | How Dopamine's exploit selection + jailbreak pipeline work |
| `research/compatibility-matrix.md` | Every exploit's support rules and the target verdict |
| `research/firmware-analysis.md` | Target firmware identity and detection surface |
| `research/blockers.md` | Ranked blockers and recommended next actions |
| `research/experiment-log.md` | Chronological log with evidence levels |
| `research/kernel-diff-22H31-vs-22H352.txt` | Generated 18.7.1-vs-18.7.8 kernelcache diff |
| `artifacts/Dopamine.ipa` | CI-built IPA (run `43869468471`), ad-hoc signed |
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
| `tools/ipsw_manifest.py` | IPSW central-directory diff by CRC32 (no download) |
| `tools/im4p_unpack.py` | IM4P -> Mach-O unpacker (lzfse) |
| `tools/check_environment.py` | Read-only host capability probe |
| `tools/verify_oursword.py` | Static conformance check for `Exploits/OurSword` |
| `tools/kernel_functions.py` | Function index of a stripped kernelcache (`bl` targets + `pacibsp` + post-`ret`/post-tail-call) |
| `tools/func_census.py` | Per-TU guard/compare census on real function boundaries, compared across builds |
| `tools/func_names.py` | Names a stripped function from the `__func__`/`__FILE__` strings it references |
| `tools/chunk_diff.py` | Instruction-level diff of two code chunks in two builds |
| `tools/decision_census.py` | Census of the kernel's decision points (branches / compares) per translation unit |
| `tools/handler_census.py` | Census of one handler (e.g. `icmp6_ctloutput`) across kernelcaches |
| `tools/diff_classify.py` | Classifies a two-kernelcache diff into structural / positional / behavioural |
| `tools/check_pbxproj.py` | Verifies the Xcode project registers the exploit targets |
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
exploit was executed. The only source change made to runnable code is the
`ClearSword`/`DarkSword` support-range widening described above (the two exploit
binaries themselves are unchanged). The iOS app cannot be built on this Windows
host (macOS + Xcode + THEOS are required); use the GitHub Actions workflow.

A range entry is a **selection gate, not a working-exploit claim**. The app
will happily select `ClearSword` on 18.7.8 because the range says so; whether
the exploit survives on the device is a separate, still-open question.

## Building the IPA (GitHub Actions)

1. Push this tree to your own GitHub repo (public => free Actions minutes).
2. Actions tab -> "Build IPA" -> Run workflow (or push a `v*` tag).
3. Download the `Dopamine-ipa` artifact (or the Release asset for tags).
4. Re-sign it with your own Apple ID on Windows (e.g. Sideloadly) and install.

The produced IPA is only ad-hoc (`ldid`) signed and will not install as-is.

The last successful run is `43869468471`; its artifact is checked in at
`artifacts/Dopamine.ipa` (55,425,987 bytes) for convenience. It contains
`DarkSword`/`ClearSword`/`momentarius` and the widened `18.7.8` ranges, but
**not** `OurSword` - that exploit was not yet in the Xcode project when that
run was built.

`OurSword` **is** a real Xcode target now (added in `87bf25b`; the project
file is checked by `tools/check_pbxproj.py`), so the next CI run produces an
IPA that actually contains the exploit.

The CI workflow pins the four upstream dependencies explicitly (the source drop
arrived with empty submodule directories): ChOma `7dccded6`, XPF `9e12b8fa`,
opainject `849bb296`, litehook `0d9d17af` - see
`.github/workflows/build-ipa.yml:42-45`.
