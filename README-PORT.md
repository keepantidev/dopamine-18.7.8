# Dopamine port workspace - A12 / iOS 18.7.8

This workspace contains a **read-only source analysis and tooling** effort toward
porting Dopamine (upstream `3.0.10`) to the iPhone XS (Apple A12, arm64e) on
**iOS 18.7.8 (build 22H352)**.

The upstream `README.md` is left untouched. This file documents the port work.

## Headline finding

iOS 18.7.8 / A12 was **not** covered by any kernel exploit's authored support
range (`ClearSword`/`DarkSword` stopped at `18.7.1`), so upstream Dopamine
reported `Unsupported`.

Two things were done:

1. **Static evidence** (E11/E12): the 22H352 kernel is Darwin 24.6.0 with the
   same XNU major/minor/patch as 18.7.1; kernel **data** is ~byte-stable
   (`__DATA` 99%, `__DATA_CONST` 80%), which supports (not proves) that struct
   offsets still hold, while kernel **code** (`__TEXT_EXEC`) is materially
   reworked (~27% positional agreement even after shift alignment).
2. **Port action**: `ClearSword` and `DarkSword` `DPSupportedRanges` were widened
   from `15.0-18.7.1` to `15.0-18.7.8`, so the app now treats 18.7.8 as
   supported and selects `ClearSword` (prio 895). A GitHub Actions workflow
   (`.github/workflows/build-ipa.yml`) builds the IPA.

**This does not prove the exploit works on 22H352** — kernel code is not
byte-stable, so bug/primitive survivability is UNCONFIRMED until built and run
on a device you own. See `research/experiment-log.md` (E11/E12/E13).

## What is here

| Path | Purpose |
| --- | --- |
| `research/upstream-architecture.md` | How Dopamine's exploit selection + jailbreak pipeline work |
| `research/compatibility-matrix.md` | Every exploit's support rules and the target verdict |
| `research/firmware-analysis.md` | Target firmware identity and detection surface |
| `research/blockers.md` | Ranked blockers and recommended next actions |
| `research/experiment-log.md` | Chronological log with evidence levels |
| `research/kernel-diff-22H31-vs-22H352.txt` | Generated 18.7.1-vs-18.7.8 kernelcache diff |
| `tools/inspect_firmware.py` | Read-only port of the exploit-gating logic |
| `tools/analyze_ipsw.py` | Read-only IPSW / kernelcache inspector |
| `tools/fetch_kernelcache.py` | HTTP-Range extractor for the kernelcache |
| `tools/diff_kernels.py` | Structural diff of two kernelcaches |
| `tools/check_environment.py` | Read-only host capability probe |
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

## Building the IPA (GitHub Actions)

1. Push this tree to your own GitHub repo (public => free Actions minutes).
2. Actions tab -> "Build IPA" -> Run workflow (or push a `v*` tag).
3. Download the `Dopamine-ipa` artifact (or the Release asset for tags).
4. Re-sign it with your own Apple ID on Windows (e.g. Sideloadly) and install.

The produced IPA is only ad-hoc (`ldid`) signed and will not install as-is.
