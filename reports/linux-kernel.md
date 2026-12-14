# Linux kernel signature checks

This update adds six public 4 KiB arm64 GKI pairs: Android 12 / 5.10.205,
.218 and .226; Android 13 / 5.10.209, .223 and .234. It also adds two
disjoint test builds and a way to make a **private** pattern set when the
target's text map is available. No private patterns are shipped.

All tables count distinct addresses per image unless otherwise stated.
Automatic names are a subset, never additional matches. The baseline is
[1839573](https://github.com/NeverSight/signatures/blob/18395730ae910faa4005ce3dae5baeca5cd84ad1/reports/linux-kernel.md).
The same Release CLI, input pairs and strict checks are used for both
sides. See [instructions](../linux-kernel/README.md#checking-the-actual-matcher).

## Cross-build: public patterns, no target map

The [six evaluation pairs](../validation/linux-kernel/holdouts.json) are
excluded from generation, helper checks and veto maps. The first four
repeat the previous evaluation; the last two are new. No per-release
exceptions are used. The public matcher reports **candidates**. An address
is verified only if every row, name and alias agrees with the executable
ELF function and llvm-nm at the exact address and size. Automatic names
also require independent image evidence.

| Release | Old raw | Old verified | New raw | New verified | Rejected | Auto |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `5.10.209-android12-9-00011-gc02e95e82b34-ab11788327` | 10,409 | 10,402 | 10,513 | 10,500 | 13 | 87 |
| `5.10.228-android13-4-00002-g136bac6645bb-ab12915951` | 6,674 | 6,653 | 8,477 | 8,401 | 76 | 68 |
| `5.10.0-30-cloud-amd64` | 13 | 13 | 13 | 13 | 0 | 0 |
| `5.10.0-30-686-pae` | 512 | 512 | 512 | 512 | 0 | 0 |
| `5.10.233-android12-9-00038-g04560d087a0d-ab13005720` | 6,464 | 6,422 | 6,769 | 6,731 | 38 | 58 |
| `5.10.236-android13-4-00004-gddfe089e2cec-ab13511973` | 7,550 | 7,531 | 8,253 | 8,211 | 42 | 54 |
| Total | 31,622 | 31,533 | 34,537 | 34,368 | 169 | 267 |

On the four repeated pairs, verified addresses changed from
17,580 to 19,426; unverified addresses changed from
28 to 89. Across all six pairs, the strict checker
excluded 169 addresses for mismatched primary names (previously
89 unverified addresses). None carried automatic names. The
number of rejected candidates **increased**: do not treat the raw output
as a list of recovered symbols. On the four arm64 pairs, the checker
returned a nonzero status and wrote a partial `--verified-json` subset;
on the two x86 pairs it accepted all candidates. Rechecking all six
exports gave 34,368 verified addresses, with no rejected rows.
This sample is not a guarantee about unseen kernels.
Identical bytes do not prove the name, version or prototype.

## With target evidence: separate private replays

These numbers are **not blind coverage**. For each of the four arm64
test builds, its own llvm-nm text listing supplied file offsets and names
only. No target ELF sizes or target donor bodies were supplied to the
[private generator](../linux-kernel/README.md#private-patterns-for-a-mapped-arm64-image).
The 45 arm64 donors supplied complete literal bodies. The private PAT was
then reloaded using `--sig-file`. The independent extent check against the
target ELF rejected no returned address, alias, size or automatic name.
The images' maps and private outputs never feed the public PATs.

| Mapped release | PATs | Supported sites | Verified replay | Auto |
| --- | ---: | ---: | ---: | ---: |
| `5.10.209-android12-9-00011-gc02e95e82b34-ab11788327` | 12,260 | 12,260 | 12,112 | 85 |
| `5.10.228-android13-4-00002-g136bac6645bb-ab12915951` | 9,289 | 9,289 | 9,156 | 68 |
| `5.10.233-android12-9-00038-g04560d087a0d-ab13005720` | 8,390 | 8,390 | 8,254 | 56 |
| `5.10.236-android13-4-00004-gddfe089e2cec-ab13511973` | 9,090 | 9,090 | 8,968 | 54 |
| Total | 39,029 | 39,029 | 38,490 | 263 |

A single pattern can support multiple sites. NeverD does not discover
every site. The map alone does not certify an end address. Even where a
donor body is identical, an interior text label or competing length
excludes the claim rather than guessing a boundary.

## Inventory

[Public input receipts](../validation/linux-kernel/sources.json) list
26 Android CI builds and 16 Debian package pairs. The per-target
`vmlinux.sources.json` files record input, section and pack hashes,
GNU build IDs, page sizes, releases and dispositions for every build.

| Target | ELFs | Function names | Extents | Supplement PATs | Helper PATs | All PATs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arm/64 | 45 | 3,333,566 | 3,260,629 | 2,375,139 | 16 | 2,375,155 |
| x86/64 | 6 | 418,120 | 417,582 | 279,492 | 2 | 279,494 |
| x86/32 | 4 | 170,019 | 169,297 | 158,164 | 2 | 158,166 |
| Total | 55 | 3,921,705 | 3,847,508 | 2,812,795 | 20 | 2,812,815 |

Of the source extents, 207,900 share patterns across donors and
130 are covered by existing helpers. Exclusions include
199,513 conflicting names, 24,010 invalid occurrences or
map vetoes, 434,156 CFI table entries, 116,632 short,
51,473 unaligned and 899 zero-size extents.
All kernel patterns are literal through the last byte. A compact CRC
window would also accept different bytes for 3,737 supplement
patterns on these sources and controls.

## Same-build replay

Every returned address passed the name, alias, size and automatic-name
checks. The unpaired `7.2.0-rc9-4k` contributes to inventory only. This
is not a measure of cross-build accuracy or complete function discovery.

| Target | Pairs | Rows | Verified addresses | Auto |
| --- | ---: | ---: | ---: | ---: |
| arm/64 | 44 | 2,239,541 | 2,239,541 | 181,000 |
| x86/64 | 6 | 215,939 | 215,939 | 168,321 |
| x86/32 | 4 | 104,621 | 104,621 | 63,296 |
| Total | 54 | 2,560,101 | 2,560,101 | 412,617 |

| Target | Donor label | Extents | Verified addresses | Auto |
| --- | --- | ---: | ---: | ---: |
| arm/64 | `5.10.205-android12-9-dirty` | 91,441 | 52,405 | 974 |
| arm/64 | `5.10.223-android13-4-00011-ga33040a671e2-dirty` | 97,979 | 59,153 | 1,041 |
| arm/64 | `5.15.153-android13-8-00026-g06276351e9ff-dirty` | 99,592 | 59,176 | 1,117 |
| arm/64 | `5.15.164-android14-11-maybe-dirty` | 89,975 | 48,851 | 1,061 |
| arm/64 | `6.1.93-android14-11-maybe-dirty` | 58,346 | 47,567 | 7,287 |
| arm/64 | `6.12.45-android16-5-maybe-dirty-4k` | 65,991 | 48,720 | 7,857 |
| arm/64 | `6.12.96-android16-7-maybe-dirty-4k` | 68,822 | 50,807 | 8,052 |
| arm/64 | `6.18.24-android17-5-maybe-dirty-4k` | 69,548 | 59,606 | 9,037 |
| arm/64 | `6.18.33-android17-6-maybe-dirty-4k` | 70,536 | 65,597 | 9,662 |
| arm/64 | `6.6.46-android15-8-maybe-dirty-4k` | 62,458 | 46,992 | 6,973 |
| arm/64 | `7.2.0-rc9-android18-0-maybe-dirty-neverc-preview-4k` | 72,130 | 62,222 | 10,273 |
| arm/64 | `7.3.0-android18-0-maybe-dirty-neverc-production-4k` | 72,252 | 62,754 | 10,278 |
| arm/64 | `Debian-4.19.249-2-arm64` | 38,271 | 37,219 | 162 |
| arm/64 | `Debian-5.10.223-1-arm64` | 44,560 | 23,429 | 103 |
| arm/64 | `Debian-6.1.170-3-cloud-arm64` | 44,752 | 25,043 | 104 |
| arm/64 | `Debian-6.1.176-1-arm64` | 50,491 | 26,486 | 104 |
| arm/64 | `Debian-6.12.117-1-arm64` | 57,962 | 26,734 | 621 |
| arm/64 | `Debian-7.3.8-1-arm64` | 67,094 | 32,107 | 729 |
| arm/64 | `GKI-android12-5.10-4k-11524091` | 60,682 | 52,227 | 1,059 |
| arm/64 | `GKI-android12-5.10-4k-11525972` | 60,703 | 52,239 | 1,059 |
| arm/64 | `GKI-android12-5.10-4k-12171750` | 60,786 | 52,312 | 1,063 |
| arm/64 | `GKI-android12-5.10-4k-12220661` | 60,730 | 52,248 | 1,062 |
| arm/64 | `GKI-android12-5.10-4k-12786767` | 60,922 | 52,443 | 1,059 |
| arm/64 | `GKI-android12-5.10-4k-13656953` | 61,000 | 52,574 | 1,060 |
| arm/64 | `GKI-android13-5.10-4k-11838729` | 97,770 | 58,890 | 1,243 |
| arm/64 | `GKI-android13-5.10-4k-12787140` | 97,840 | 58,935 | 1,245 |
| arm/64 | `GKI-android13-5.10-4k-13224473` | 98,070 | 58,986 | 1,244 |
| arm/64 | `GKI-android13-5.10-4k-13792087` | 98,218 | 59,025 | 1,246 |
| arm/64 | `GKI-android13-5.10-4k-16633389` | 98,582 | 59,277 | 1,258 |
| arm/64 | `GKI-android13-5.15-4k-16251464` | 100,266 | 59,426 | 1,350 |
| arm/64 | `GKI-android13-5.15-4k-17090713` | 100,577 | 59,599 | 1,361 |
| arm/64 | `GKI-android14-5.15-4k-15768021` | 90,404 | 47,017 | 1,300 |
| arm/64 | `GKI-android14-5.15-4k-16967605` | 90,496 | 47,063 | 1,304 |
| arm/64 | `GKI-android14-6.1-4k-16362431` | 58,983 | 48,158 | 7,346 |
| arm/64 | `GKI-android14-6.1-4k-17087230` | 59,100 | 48,248 | 7,374 |
| arm/64 | `GKI-android15-6.6-16k-15768211` | 63,584 | 47,767 | 7,070 |
| arm/64 | `GKI-android15-6.6-16k-16736937` | 63,660 | 47,820 | 7,063 |
| arm/64 | `GKI-android15-6.6-4k-16736937` | 63,672 | 47,827 | 7,064 |
| arm/64 | `GKI-android16-6.12-16k-16367734` | 68,361 | 50,627 | 8,041 |
| arm/64 | `GKI-android16-6.12-16k-17208047` | 70,768 | 51,300 | 8,080 |
| arm/64 | `GKI-android16-6.12-4k-17208047` | 70,189 | 51,037 | 8,305 |
| arm/64 | `GKI-android17-6.18-16k-16245911` | 69,809 | 64,683 | 9,031 |
| arm/64 | `GKI-android17-6.18-16k-17093686` | 69,818 | 64,637 | 8,955 |
| arm/64 | `GKI-android17-6.18-4k-17093686` | 70,185 | 60,308 | 9,323 |
| x86/64 | `Debian-4.19.249-2-amd64` | 39,291 | 34,185 | 32,909 |
| x86/64 | `Debian-5.10.223-1-amd64` | 44,750 | 38,952 | 37,586 |
| x86/64 | `Debian-6.1.170-3-cloud-amd64` | 46,252 | 20,334 | 0 |
| x86/64 | `Debian-6.1.176-1-amd64` | 49,274 | 20,861 | 0 |
| x86/64 | `Debian-6.12.117-1-amd64` | 110,633 | 49,259 | 47,874 |
| x86/64 | `Debian-7.3.8-1-amd64` | 127,382 | 52,348 | 49,952 |
| x86/32 | `Debian-4.19.249-2-i386` | 36,802 | 30,821 | 29,679 |
| x86/32 | `Debian-5.10.223-1-i386` | 41,653 | 34,784 | 33,617 |
| x86/32 | `Debian-6.1.170-3-i386` | 45,421 | 19,513 | 0 |
| x86/32 | `Debian-6.1.176-1-i386` | 45,421 | 19,503 | 0 |

## Five veto controls

These arm64 Images supply only negative evidence to the public pack and
are **not holdouts**. Every reported spelling was found in the corresponding
text map and the complete donor-length bytes were corroborated. Target
sizes cannot be verified independently on these controls.

| Reference | Old supported | New supported | Auto |
| --- | ---: | ---: | ---: |
| `5.10.209-android12-9-dirty` | 6,084 | 6,084 | 57 |
| `6.12.38+deb13-arm64` | 2,945 | 2,945 | 63 |
| `5.10.60-v8+` | 458 | 458 | 6 |
| `4.9.292-gab4493f31457-ab8272301` | 3 | 3 | 2 |
| `4.15.0-20-generic` | 100 | 100 | 4 |

The local `5.10.209-android12-9-dirty` control differs from the official
5.10.209 builds. The public pack supports 6,084 of 56,760 cataloged
entries (10.72%). In a **separate** private replay using the
target map, 7,402 addresses were corroborated (13.04%), including
56 automatic names. The two counts overlap and must not be added.
Reversing the donor order reproduced the same private PAT, site list and
receipt. Digest and length evidence here refers to donors, not proof of
target function boundaries.

CLI SHA-256: `2c7fcb0505515356e2a80c96b1ab0fb880ca52ba69de184e3bafaf0370f841c8`.
