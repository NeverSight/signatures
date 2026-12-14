# Linux kernel signature checks

The same Release NeverD CLI ran with `sigs --auto --json` on each image.
Counts are **distinct addresses per image** unless marked as rows or
patterns. Automatic names are a subset, not an additional count.
The [previous pack](https://github.com/NeverSight/signatures/blob/a720d3aa9f340d8762929415a649d82339b9e044/reports/linux-kernel.md)
is the baseline. Both packs are graded with the new checks wherever
compared below. See [replay instructions](../linux-kernel/README.md#checking-the-actual-matcher).

## Cross-build test: four independent pairs

None of these [four builds](../validation/linux-kernel/holdouts.json)
supplied patterns, helper checks or veto maps. The strict checker requires
the primary name and **every** alias at the exact address and nonzero ELF
function size. It also checks automatic name evidence. Any failing row
excludes the entire address from `--verified-json`. The checker returns
nonzero on a partial result. **The raw matcher still returns candidates.**

| Held-out release | Old raw | Old verified | New raw | New verified | Rejected | Auto | Wrong auto |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `5.10.209-android12-9-00011-gc02e95e82b34-ab11788327` | 10,486 | 10,479 | 10,409 | 10,402 | 7 | 86 | 0 |
| `5.10.228-android13-4-00002-g136bac6645bb-ab12915951` | 6,095 | 5,979 | 6,674 | 6,653 | 21 | 43 | 0 |
| `5.10.0-30-cloud-amd64` | 13 | 13 | 13 | 13 | 0 | 0 | 0 |
| `5.10.0-30-686-pae` | 512 | 511 | 512 | 512 | 0 | 0 | 0 |
| All | 17,106 | 16,982 | 17,608 | 17,580 | 28 | 129 | 0 |

These are different builds even where the release numbers match. In
particular, the Android 12 holdout is not the local `-dirty` Image below.
The new raw output contained 28 unverified addresses;
0 had automatic names. The reported rejections include
5 supported primary names with an unsupported alias. A second check
matched the full donor-body SHA-256 and spelling of every verified row.

A preliminary run on these pairs exposed a limitation of a compact PAT:
one 440-byte function had the expected name and size, yet six instructions
inside the 255-byte checksum window differed. The prefix, CRC and tail
all matched. This motivated switching **all** kernel PATs to literals;
the holdouts were rerun, not used to generate patterns or per-image
exclusions. They are not a fresh evaluation of that policy choice.
This is a small cross-build sample,
not a guarantee about unseen systems. With only an unpaired Image, do not
interpret raw candidates as verified symbols.

## Inventory

| Target | ELFs | Function names | Extents | Supplement PATs | Helper PATs | Total PATs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arm/64 | 39 | 2,857,283 | 2,784,538 | 2,079,396 | 16 | 2,079,412 |
| x86/64 | 6 | 418,120 | 417,582 | 279,492 | 2 | 279,494 |
| x86/32 | 4 | 170,019 | 169,297 | 158,164 | 2 | 158,166 |
| All | 49 | 3,445,422 | 3,371,417 | 2,517,052 | 20 | 2,517,072 |

Each executable ELF function extent was audited, including those that
cannot be published safely. 168,969 repeated extents share a stored pattern;
100 were already represented by a retained helper. Exclusions:
179,094 conflicting names, 23,496 invalid occurrences or map vetoes,
332,059 CFI table extents, 114,666 too short, 35,232 unaligned
and 749 zero length.

All kernel PATs now state every byte with an empty CRC window, including
the helpers. For 2,879 emitted patterns, the compact alternative would
also accept different bytes in the inventory or veto checks. This count
does not include the independent holdouts. Full literals cost more storage;
they are not a claim that identical code implies the same name.

The helper packs lost 14 padded intervals and two additional 32-byte
variants of `rb_first` and `rb_last`. The latter also occur as
`rust_helper_rb_first` and `rust_helper_rb_last` on Debian arm64 7.3.
A matching body length alone is insufficient. Each retained helper
passed the joint inventory; the publication tests check this separately.

## Same-build replay

| Target | Pairs | Rows | Verified addresses | Auto | Wrong auto |
| --- | ---: | ---: | ---: | ---: | ---: |
| arm/64 | 38 | 1,905,818 | 1,905,818 | 174,088 | 0 |
| x86/64 | 6 | 215,939 | 215,939 | 168,321 | 0 |
| x86/32 | 4 | 104,621 | 104,621 | 63,296 | 0 |
| All | 48 | 2,226,378 | 2,226,378 | 405,705 | 0 |

Every returned row passed without a name, alias or size exception.
This is **not** a cross-build estimate or a measure of complete function
discovery. The unpaired `7.2.0-rc9-4k` contributes to the inventory only.
For example, before adding the 5.10.238 Android 13 donor the old library
had 6,375 candidates there. Matching the primary name and length alone
accepted 6,284, but checking aliases left 6,244. Its new result below is
a same-build replay, not another holdout.

[Public inputs](../validation/linux-kernel/sources.json) identify Android
CI builds and Debian packages. Each target's `vmlinux.sources.json` also
records release banners, build IDs, section and input digests, and per-build
dispositions. The extent column includes rejected and shared extents.

| Target | Build label | Extents | Verified addresses | Auto |
| --- | --- | ---: | ---: | ---: |
| arm/64 | `5.10.205-android12-9-dirty` | 91,441 | 52,405 | 974 |
| arm/64 | `5.10.223-android13-4-00011-ga33040a671e2-dirty` | 97,979 | 59,154 | 1,041 |
| arm/64 | `5.15.153-android13-8-00026-g06276351e9ff-dirty` | 99,592 | 59,179 | 1,117 |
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
| arm/64 | `GKI-android12-5.10-4k-11524091` | 60,682 | 52,237 | 1,059 |
| arm/64 | `GKI-android12-5.10-4k-12220661` | 60,730 | 52,260 | 1,062 |
| arm/64 | `GKI-android12-5.10-4k-13656953` | 61,000 | 52,588 | 1,060 |
| arm/64 | `GKI-android13-5.10-4k-13792087` | 98,218 | 59,061 | 1,247 |
| arm/64 | `GKI-android13-5.10-4k-16633389` | 98,582 | 59,283 | 1,258 |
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

## Five arm64 controls used only for vetoes

These raw Images have text names but no paired ELF sizes. Their maps
**remove** conflicting patterns; they cannot supply a name or length.
They are calibration data, not holdouts. The old and new comparisons
use all text aliases, including labels outside the earlier restricted
catalog. A bad row has a conflicting spelling or no supporting text
entry. For every new row, all names agree with that map and the bytes
over the donor length hash to a matching source extent. This does not
establish the function end on the target.

| Reference | Old addresses | Old supported | Old bad rows | New supported | Auto |
| --- | ---: | ---: | ---: | ---: | ---: |
| `5.10.209-android12-9-dirty` | 6,475 | 6,101 | 374 | 6,084 | 57 |
| `6.12.38+deb13-arm64` | 3,106 | 2,952 | 154 | 2,945 | 63 |
| `5.10.60-v8+` | 553 | 456 | 97 | 458 | 6 |
| `4.9.292-gab4493f31457-ab8272301` | 4 | 3 | 1 | 3 | 2 |
| `4.15.0-20-generic` | 105 | 100 | 5 | 100 | 4 |

For `5.10.209-android12-9-dirty`, 265 conflicting and
109 unmapped old rows are no longer reported. Compared to
the old supported set, 17 addresses were lost and 0 gained.
The new result covers 6,084 of 56,760 cataloged entries
(10.72%). No unsupported automatic names were observed on these controls.

CLI SHA-256: `2c7fcb0505515356e2a80c96b1ab0fb880ca52ba69de184e3bafaf0370f841c8`.
