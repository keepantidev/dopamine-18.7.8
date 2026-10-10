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
| **OurSword** (ours) | Kernel | 700 | 18.7.2-18.7.8 | A12, A13 | — |
| badRecovery | PAC | 1000 | 15.0-15.4.1 | all | include 19F5047e, 19F5057e, 19F5062g |
| momentarius | PPL | 999 | 15.0-26.0.1 | A12, A13 | include 23B5044l, 23B5059e, 23B5064e |
| dmaFail | PPL | 1000 | 15.0-16.5.1 | excludes A15, A16 on build 20F75 | include 20G5026e, 20G5037d, 20G5047d, 20G5058d |
| Titan | PPL | 999 | 16.1-17.3.1 | A14-A17 | include 21E5184i/k, 21E5195e, 21E5200d |

Range endpoints are inclusive. `DPSupportInclude` only matters when the version
is **already outside** every range (e.g. an iOS 26.1 beta build pinned by build
string); `DPSupportExclude` only matters when the version is **inside** a range.

## Target: iPhone XS (A12, arm64e), iOS 18.7.8 (22H352)

| Type | Available? | Selected |
| --- | --- | --- |
| Kernel | YES (ours) | OurSword — `18.7.2-18.7.8`, A12/A13, prio 700. The upstream exploits still do not cover the target (18.7.8 is outside ClearSword/DarkSword `15.0-18.7.1` and outside the `26.0` range; kfd/weightBufs/multicast are all older) |
| PAC | n/a | not required (arm64e, iOS >= 15.2) |
| PPL | YES | momentarius (range `15.0-26.0.1`, A12 supported) |

`DOEnvironmentManager isSupported` = **YES** because OurSword provides a kernel
exploit. **Caveat:** OurSword is an UNVERIFIED prototype — this is a
*registration* result, not a demonstration that it works on 22H352. See
`Exploits/OurSword/README.md`. (The UI's hardcoded `versionSupportString` still
reads `... 18.7.1 ...`; that is a separate display string.)

## Reference: same device on iOS 18.7.1 (22H31)

| Type | Available? | Selected |
| --- | --- | --- |
| Kernel | YES | ClearSword (prio 895 > DarkSword 890) |
| PAC | n/a | not required |
| PPL | YES | momentarius |

`isSupported` = **YES**. This is the nearest authored-supported A12 firmware, one
point release below the target.
