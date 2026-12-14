# Linux kernel signature checks

The comparison uses the same Release NeverD CLI and the same input files for
both runs. The baseline is the initial full inventory at `3f0664c`, not the
older six-helper library. [Public inputs](../validation/linux-kernel/sources.json)
give the Android CI build and target or the Debian package, SHA-256 and
member path. The [generator and replay instructions](../linux-kernel/README.md)
describe how to verify an image pair and grade CLI results with LLVM.

## Inventory

| Target | ELFs | Function names | Extents | Supplement PATs | Helper PATs | Total PATs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arm/64 | 30 | 2,199,465 | 2,129,161 | 1,635,924 | 24 | 1,635,948 |
| x86/64 | 5 | 371,800 | 371,330 | 236,999 | 6 | 237,005 |
| x86/32 | 3 | 124,512 | 123,876 | 116,356 | 6 | 116,362 |
| All | 38 | 2,695,777 | 2,624,367 | 1,989,279 | 36 | 1,989,315 |

1,665 distinct patterns require literal bytes because a different byte
sequence could pass the compact CRC test. Identical bytes used under
disjoint names or found at invalid positions remain excluded. A shared
body is stored once per target, not once per matching kernel.

## Same-build checks

Counts are distinct addresses per input, not rows or newly renamed
functions. The baseline column counts candidates with the exact symbol
name. The updated column counts **all** candidate addresses. Every one
has a name and size confirmed by `llvm-nm -S` at that address. The last
column is the subset eligible for automatic naming. No automatic name
disagreed with the text symbols. A build included in extraction is not
a test of cross-build generalization.

Across 37 paired images: **1,733,491** confirmed addresses,
**369,165** eligible for automatic naming. The separate unpaired
ELF below is excluded from these totals. There were 17 extra rows
from the legacy rbtree packs with alignment extending past the ELF size.
Each had an exact vmlinux match at the same address with the same name,
so none contributes a second address or an additional size match.

### Android CI

| Target | Release from ELF | Page | Baseline exact | Updated exact | Auto |
| --- | --- | --- | ---: | ---: | ---: |
| arm/64 | `5.10.198-android12-9-00026-g098dad372e02-ab11524091` | 4 KiB | 2,550 | 52,308 | 1,059 |
| arm/64 | `5.10.209-android12-9-00017-g03a8268611be-ab12220661` | 4 KiB | 2,568 | 52,340 | 1,062 |
| arm/64 | `5.10.269-android13-4-ga4c2f82969bc-ab16633389` | 4 KiB | 3,461 | 59,392 | 1,258 |
| arm/64 | `5.15.223-android13-8-gb2db35955f70-ab17090713` | 4 KiB | 3,594 | 59,684 | 1,361 |
| arm/64 | `5.15.216-android14-11-gf0282d177107-ab16967605` | 4 KiB | 619 | 47,116 | 1,304 |
| arm/64 | `6.1.182-android14-11-gdf978b19f956-ab17087230` | 4 KiB | 3,981 | 48,285 | 7,374 |
| arm/64 | `6.6.143-android15-8-gbf768be0eed0-ab16736937-4k` | 4 KiB | 3,250 | 47,845 | 7,064 |
| arm/64 | `6.12.97-android16-7-g68cbc68b62af-ab17208047-4k` | 4 KiB | 2,300 | 51,048 | 8,306 |
| arm/64 | `6.18.39-android17-6-g17b650a4e41b-ab17093686-4k` | 4 KiB | 5,590 | 60,313 | 9,324 |
| arm/64 | `6.6.143-android15-8-gbf768be0eed0-ab16736937` | 16 KiB | 3,091 | 47,838 | 7,063 |
| arm/64 | `6.12.97-android16-7-g68cbc68b62af-ab17208047` | 16 KiB | 3,293 | 51,330 | 8,081 |
| arm/64 | `6.18.39-android17-6-g17b650a4e41b-ab17093686` | 16 KiB | 6,022 | 64,646 | 8,956 |

### Debian

| Target | Release from ELF | Page | Baseline exact | Updated exact | Auto |
| --- | --- | --- | ---: | ---: | ---: |
| arm/64 | `4.19.0-21-arm64` | 4 KiB | 1 | 37,227 | 162 |
| arm/64 | `5.10.0-32-arm64` | 4 KiB | 2 | 23,449 | 103 |
| arm/64 | `6.1.0-50-arm64` | 4 KiB | 45 | 26,501 | 104 |
| arm/64 | `6.12.117+deb13-arm64` | 4 KiB | 41 | 26,867 | 621 |
| arm/64 | `7.3.8+deb14-arm64` | 4 KiB | 55 | 32,139 | 729 |
| x86/64 | `4.19.0-21-amd64` | — | 0 | 34,185 | 32,909 |
| x86/64 | `5.10.0-32-amd64` | — | 3 | 38,953 | 37,586 |
| x86/64 | `6.1.0-50-amd64` | — | 20,861 | 20,861 | 0 |
| x86/64 | `6.12.117+deb13-amd64` | — | 2 | 49,259 | 47,874 |
| x86/64 | `7.3.8+deb14-amd64` | — | 1 | 52,348 | 49,952 |
| x86/32 | `4.19.0-21-686-pae` | — | 25 | 30,821 | 29,679 |
| x86/32 | `5.10.0-32-686-pae` | — | 66 | 34,784 | 33,617 |
| x86/32 | `6.1.0-50-686-pae` | — | 19,504 | 19,503 | 0 |

### Local pairs

| Target | Release from ELF | Page | Baseline exact | Updated exact | Auto |
| --- | --- | --- | ---: | ---: | ---: |
| arm/64 | `5.10.205-android12-9-dirty` | 4 KiB | 53,569 | 52,790 | 976 |
| arm/64 | `5.10.223-android13-4-00011-ga33040a671e2-dirty` | 4 KiB | 59,341 | 59,182 | 1,041 |
| arm/64 | `5.15.153-android13-8-00026-g06276351e9ff-dirty` | 4 KiB | 59,336 | 59,209 | 1,117 |
| arm/64 | `5.15.164-android14-11-maybe-dirty` | 4 KiB | 48,919 | 48,884 | 1,061 |
| arm/64 | `6.1.93-android14-11-maybe-dirty` | 4 KiB | 47,622 | 47,603 | 7,287 |
| arm/64 | `6.6.46-android15-8-maybe-dirty-4k` | 4 KiB | 47,036 | 47,005 | 6,973 |
| arm/64 | `6.12.45-android16-5-maybe-dirty-4k` | 4 KiB | 48,754 | 48,736 | 7,858 |
| arm/64 | `6.12.96-android16-7-maybe-dirty-4k` | 4 KiB | 50,852 | 50,828 | 8,053 |
| arm/64 | `6.18.24-android17-5-maybe-dirty-4k` | 4 KiB | 59,636 | 59,620 | 9,038 |
| arm/64 | `6.18.33-android17-6-maybe-dirty-4k` | 4 KiB | 65,625 | 65,606 | 9,662 |
| arm/64 | `7.3.0-android18-0-maybe-dirty-neverc-production-4k` | 4 KiB | 62,776 | 62,759 | 10,278 |
| arm/64 | `7.2.0-rc9-android18-0-maybe-dirty-neverc-preview-4k` | 4 KiB | 62,233 | 62,227 | 10,273 |

### Unpaired ELF

Scanning the unstripped `7.2.0-rc9-4k` reference itself gave
68,731 matching addresses. The symbol table is available to the
loader in this case; this is only a consistency check.

### Held-out images

These inputs are not extraction sources. The reference here is an
independently collected symbol catalog, not complete ELF function sizes.
Unknown and differently named candidates are excluded from exact counts.
Do not combine these numbers with the same-build results.

The automatic names were also checked against the full text symbol list.
One of them, `secondary_startup` on 6.12.38, is present there but outside
the restricted catalog. It counts towards Auto, not Updated exact.

| Reference | Baseline exact | Updated candidates | Updated exact | Auto | Wrong auto |
| --- | ---: | ---: | ---: | ---: | ---: |
| `5.10.209-android12-9-dirty` | 6,749 | 6,475 | 6,101 | 57 | 0 |
| `6.12.38+deb13-arm64` | 44 | 3,106 | 2,946 | 63 | 0 |
| `5.10.60-v8+` | 5 | 553 | 456 | 6 | 0 |
| `4.9.292-gab4493f31457-ab8272301` | 0 | 4 | 3 | 2 | 0 |
| `4.15.0-20-generic` | 1 | 105 | 100 | 4 | 0 |

A larger corpus can **reduce** the number of accepted results for a
held-out build. For example, previously unique bytes can turn up under
a different name or at a non-function position in another image. Retain
the stricter rule rather than forcing one spelling across those images.

## Limits

The test checks each reported address against the source symbols. It
does not require NeverD to discover every function in the ELF. Some are
too short, in linker tables, or not unique. Different releases, page
sizes, link layouts and vendor builds can change the code. A shared
kernel version string, export name or module CRC is not a function-body
match. Do not turn unconfirmed candidates into automatic names.

CLI SHA-256: `2c7fcb0505515356e2a80c96b1ab0fb880ca52ba69de184e3bafaf0370f841c8`.
