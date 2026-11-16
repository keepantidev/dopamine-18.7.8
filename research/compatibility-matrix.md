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
| ClearSword | Kernel | 895 | 15.0-18.7.1; **18.7.8**; 26.0-26.0.1 | all | include 23B5044l, 23B5059e, 23B5064e |
| DarkSword | Kernel | 890 | 15.0-18.7.1; **18.7.8**; 26.0-26.0.1 | all | include 23B5044l, 23B5059e, 23B5064e |
| kfd `landa` | Kernel | 900 | 15.0-15.8.6; 16.0-16.6.1 | all | — |
| kfd `physpuppet` | Kernel | 1000 | 15.0-15.7.3; 16.0-16.3.1 | all | — |
| kfd `smith` | Kernel | 600 | 15.0-15.7.6; 16.0-16.5 | all | include 20G5026e |
| weightBufs | Kernel | 800 | 15.2-15.5 | excludes `arm64` | — |
| multicast_bytecopy | Kernel | 950 | 15.0-15.1.1 | excludes A8, A9, iPad13,6/7/10/11 | include 19C5026i |
| **OurSword** (ours) | Kernel | 700 | **18.7.8** | A12, A13 | — |
| badRecovery | PAC | 1000 | 15.0-15.4.1 | all | include 19F5047e, 19F5057e, 19F5062g |
| momentarius | PPL | 999 | 15.0-26.0.1 | A12, A13 | include 23B5044l, 23B5059e, 23B5064e |
| dmaFail | PPL | 1000 | 15.0-16.5.1 | excludes A15, A16 on build 20F75 | include 20G5026e, 20G5037d, 20G5047d, 20G5058d |
| Titan | PPL | 999 | 16.1-17.3.1 | A14-A17 | include 21E5184i/k, 21E5195e, 21E5200d |

Range endpoints are inclusive. `DPSupportInclude` only matters when the version
is **already outside** every range (e.g. an iOS 26.1 beta build pinned by build
string); `DPSupportExclude` only matters when the version is **inside** a range.

Bolded ranges are the ones added by this port. 18.7.2-18.7.7 is deliberately
claimed by nothing: that is the window the community reports as "A12 DarkSword
broken", and its XNU state was never verified here.

## Target: iPhone XS (A12, arm64e), iOS 18.7.8 (22H352)

| Type | Available? | Selected |
| --- | --- | --- |
| Kernel | YES | ClearSword (prio 895) - range `18.7.8..18.7.8`; DarkSword 890 and OurSword 700 also match. Upstream ranges `15.0-18.7.1` and `26.0-26.0.1` were left untouched |
| PAC | n/a | not required (arm64e, iOS >= 15.2) |
| PPL | YES | momentarius (range `15.0-26.0.1`, A12 supported) - the only PPL bypass in this tree that covers 18.7.8 (dmaFail ends at 16.5.1, Titan is A14+ only) |

`DOEnvironmentManager isSupported` = **YES**. The XNU side of the DarkSword
technique is **BINARY-VERIFIED** on 22H352: the touched translation units are
byte-identical to 18.7.6/18.7.7, the kernel carries the same XNU build
(`xnu-11417.140.69`), and `socket.usecount`=0x254 / `inpcb.icmp6filt`=0x148 /
`inpcb.inp6_cksum`=0x150 are unchanged. The `setsockopt`/`getsockopt` half is
additionally **EXECUTION-VERIFIED** (`tools/exploit_dryrun.py`, E15): the
kernel's own handler bytes were emulated on the 18.7.8 XS kernelcache and the
32-byte GET/SET copy, EINVAL, EMSGSIZE, the RFC 3542 zero-length clear and the
32-byte clamp all behave as the exploit expects. What is still unproven is the
physical-OOB half, the kext side (IOSurface / IOMobileFramebuffer) and any
actual execution on hardware.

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
