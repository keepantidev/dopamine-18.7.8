# Upstream architecture (Dopamine 3.0.10)

Evidence level: **SOURCE-VERIFIED** (read directly from this checkout).

## Upstream identity

| Field | Value | Source |
| --- | --- | --- |
| Project | Dopamine (iOS userland jailbreak) | `README.md` |
| Version string | `MARKETING_VERSION = 3.0.10` | `Application/Dopamine.xcodeproj/project.pbxproj:3108` |
| License | MIT | `LICENSE.md` |
| Submodules | ChOma, XPF, kfd (vendored under Exploits), opainject, litehook | `.gitmodules` |

> Pinned submodule revisions are **UNCONFIRMED**: this tree was extracted from an
> archive and contains no `.git` directory, and `git` is not installed on the
> host (see `tools/check_environment.py`). Submodule sources present on disk can
> be read, but their exact upstream commits cannot be resolved here.

## Supported platforms (as authored)

`README.md` and `DOEnvironmentManager -versionSupportString`
(`Application/Dopamine/Jailbreak/DOEnvironmentManager.m:244`):

- iOS 15.0 - 17.3.1 (arm64e, non-SPTM: PPL)
- iOS 15.0 - 17.3.1 / 17.0 - 17.3.1 (arm64e, SPTM)
- **iOS 15.0 - 18.7.1 and 26.0 - 26.0.1 (A12/A13)**
- iOS 15.0 - 18.7.1 (arm64)

## Exploit model

Exploits are separate framework bundles under
`Application/Dopamine/Exploits/<name>/`, each with an `Info.plist` that declares:

- `DPExploitType` — one of `Kernel`, `PAC`, `PPL`.
- `DPExploitFlavors` — a map of flavor name -> support rules.
- `DPExploitRequirements` — named requirements the jailbreak pipeline checks
  (e.g. `contiguousMapping`).

Support rules per flavor (`DPSupportedRanges`, `DPSupportedDevices`,
`DPSupportInclude`, `DPSupportExclude`, `DPFlavorPriority`) are evaluated by
`-[DOExploit isSupported]` (`Application/Dopamine/Jailbreak/DOExploit.m:67`).

`DOExploitManager` (`Application/Dopamine/Jailbreak/DOExploitManager.m`) loads
every `Frameworks/*/Info.plist` carrying `DPExploitType`, builds `DOExploit`
objects, and picks the highest-`DPFlavorPriority` supported exploit per type
(`_findPreferredExploitForType:`, line 37).

## Environment gate

`-[DOEnvironmentManager isSupported]`
(`DOEnvironmentManager.m:778`) requires:

1. at least one **Kernel** exploit, and
2. a **PAC** bypass if `isPACBypassRequired` (arm64e and iOS < 15.2), and
3. a **PPL** bypass if `isPPLBypassRequired` (any arm64e device).

`isPACBypassRequired` (`:763`) is `NO` for arm64e on iOS >= 15.2.
`isPPLBypassRequired` (`:773`) is `YES` for every arm64e device.

If `isSupported` is `NO`, the main button shows `Unsupported`
(`Application/Dopamine/UI/DOMainViewController.m:183`) and is disabled
(`:149`).

## Jailbreak pipeline

`-[DOJailbreaker runWithError:...]`
(`Application/Dopamine/Jailbreak/DOJailbreaker.m:573`) runs these stages in
order, aborting on the first error:

1. `gatherSystemInformation` (`:69`) — locate kernelcache/SPTM/TXM, run XPF
   patchfinding (`xpf_start_with_kernel_path`, `:86`), build the dynamic-offset
   dictionary, and stash it in `gSystemInfo`.
2. `doExploitation` (`:173`) — run the selected Kernel exploit, then PAC (if
   required), then PPL/SPTM (if required). Requires a kernel exploit to exist.
3. `buildPhysRWPrimitive` (`:230`) — `libjailbreak_physrw_pte_init` or
   `libjailbreak_physrw_init`.
4. `cleanUpExploits` (`:245`).
5. `elevatePrivileges` (`:253`) — rewrite `kread/kwrite` of proc/cred to root
   uid/gid 0, unsandbox via `mac_label_set`, set `CS_PLATFORM_BINARY`.
6. `showNonDefaultSystemApps`, `ensureDevModeEnabled` (`:320`, `:327`).
7. `ensureJailbreakRootExists` — create/relocate the randomized preboot root.
8. `prepareBootstrap` (`DOEnvironmentManager prepareBootstrap`).
9. `updateBootLogo`, `loadBasebinTrustcache` (`:345`).
10. `injectLaunchdHook` (`:376`) — boomerang XPC server + `jbctl` port stash +
    `opainject` of `launchdhook.dylib` into launchd.
11. `applyProtection` (`:423`), `createFakeLib` (`:432`) — mount fakelib, install
    `systemhook.dylib` injection.
12. `finalizeBootstrapIfNeeded`, `ensureNoDuplicateApps` (`:466`).
13. `cleanUpPostExploitation` (`:553`), then the UI triggers `finalize` (`:721`)
    which performs a userspace reboot.

## `contiguousMapping` requirement

ClearSword/DarkSword declare the `contiguousMapping` requirement. Before
starting, `-[DOJailbreaker contiguousMappingWorkaroundNeeded]` (`:758`) returns
`YES` when the requirement is present and a fresh `PurpleGfxMem` IOSurface is
not contiguous (`contiguousMappingWorks`, `:748`). The UI then offers a
workaround that crashes `backboardd` and races to steal its contiguous
allocation (`applyContiguousMappingWorkaround`, `:843`; `dominators`
`DOMainViewController.m:206`).

## Build requirements

`.github/workflows/main.yml` builds on `macos-latest` with Xcode, recursive
submodules, Procursus tooling (`ldid`, `findutils`, `sed`, `coreutils`, `make`)
and the `iPhoneOS16.5.sdk`. `Standalone/Makefile` packages `Dopamine.tar` from
`BaseBin`. Building the iOS app therefore requires **macOS + Xcode + THEOS**;
it cannot be produced with MSVC/PowerShell on Windows.
