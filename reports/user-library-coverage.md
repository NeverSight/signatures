# User-library signature coverage

These packs were generated from library objects with `neverd sigmaker`, folded
and settled against the existing signature directories, filtered, then read
back with `neverd sigmaker --verify`. Existing packs, including
`supplemental-bdsboost`, were kept. Each `<name>.sources.json` records the
source archive hashes and the lines each filter rule removed. Each source
names its archive in `library_file`, because `asset` is reserved for collected
release assets that `scripts/collect_signature_updates.py` requires.

## Packs

| Pack | Lines | Filtered out | Source |
| --- | ---: | ---: | --- |
| `pe/arm/64/openssl-msvc.pat` | 14238 | 6097 | OpenSSL 3.5.9 MSVC |
| `pe/x86/32/boost-msvc.pat` | 3879 | 5208 | Boost 1.87.0 MSVC v143 |
| `pe/x86/32/libcurl-msvc.pat` | 1929 | 613 | curl 7.53.0 and 8.11.1 (Schannel) MSVC |
| `pe/x86/32/lua-win.pat` | 2117 | 553 | Lua 5.4.8, 5.5.1 ClangCL; 5.0.3, 5.4.7 MSVC |
| `pe/x86/32/mingw-libcurl.pat` | 1062 | 180 | curl 8.11.1 MinGW-w64 |
| `pe/x86/32/mingw-lua.pat` | 592 | 85 | Lua 5.4.7 MinGW-w64 |
| `pe/x86/32/mingw-lua50.pat` | 368 | 28 | Lua 5.0.3 MinGW-w64 |
| `pe/x86/32/mingw-openssl.pat` | 5726 | 2188 | OpenSSL 3.0.16 MinGW-w64 |
| `pe/x86/32/openssl-msvc.pat` | 20324 | 7496 | OpenSSL 1.1.0, 3.0.16, 3.5.9 MSVC |
| `pe/x86/32/protobuf-msvc.pat` | 2498 | 4002 | protobuf 3.21.12 MSVC |
| `pe/x86/64/boost-msvc.pat` | 3968 | 5218 | Boost 1.87.0 MSVC v143 |
| `pe/x86/64/libcurl-msvc.pat` | 1990 | 466 | curl 7.53.0 and 8.11.1 (Schannel) MSVC |
| `pe/x86/64/lua-win.pat` | 2213 | 415 | Lua 5.4.8, 5.5.1 ClangCL; 5.0.3, 5.4.7 MSVC |
| `pe/x86/64/mingw-libcurl.pat` | 1029 | 196 | curl 8.11.1 MinGW-w64 |
| `pe/x86/64/mingw-lua.pat` | 580 | 99 | Lua 5.4.7 MinGW-w64 |
| `pe/x86/64/mingw-lua50.pat` | 358 | 38 | Lua 5.0.3 MinGW-w64 |
| `pe/x86/64/mingw-openssl.pat` | 5820 | 2360 | OpenSSL 3.0.16 MinGW-w64 |
| `pe/x86/64/openssl-msvc.pat` | 25701 | 8558 | OpenSSL 1.1.0, 3.0.16, 3.5.9 MSVC |
| `pe/x86/64/protobuf-msvc.pat` | 5692 | 6966 | protobuf 6.33.4.2 MSVC |

The Mach-O packs are unchanged by this revision:

| Pack | Lines | Source |
| --- | ---: | --- |
| `macho/arm/64/homebrew-openssl.pat` | 9818 | OpenSSL 3.6.3 Homebrew arm64 |
| `macho/arm/64/homebrew-boost.pat` | 6127 | Boost 1.88.0 Homebrew arm64 |
| `macho/arm/64/macos-lua.pat` | 615 | Lua 5.4.7 macOS arm64 |

curl 8.11.1, Lua 5.0.3 and 5.4.7, and protobuf 3.21.12 were built from
hash-pinned release archives with MSVC v143, `/O2 /MT`. curl uses Schannel and
SSPI with no optional dependencies.

## Filtering

The first revision of these packs named unrelated CRT, STL and MFC routines.
`scripts/filter_user_library_patterns.py` removes whole classes of lines from
every PE pack:

- exception funclets, hashed names and lambda bodies;
- functions owned by `std`, and C/C++ runtime and Windows SDK functions
  inlined from headers;
- lines stating fewer than 48 bytes exactly (64 for Boost and protobuf);
- routines that share identical bytes with another routine in any source
  version of the same pack (aliases stated on one line are one routine);
- routines up to 256 bytes that differ from another routine of the same length
  in at most four bytes, such as accessors that differ only by a field offset.
  A differing checksum span of up to 16 bytes counts as one difference.

The last two rules read the unfolded `sigmaker` output of the same sources.
The probes below informed the choice of these classes and thresholds, so
their results are not an independent estimate of accuracy.

## Probe measurements

Matching used `neverd sigs --json --no-debug --no-symtab --no-map` over the
whole architecture directory. "Before" is revision `2c3ca01` without these
packs. Counts are preferred candidates settled by `scripts/evaluate_probes.py`;
no address received an automatic name. MSVC map symbols in the code section
count as truth even without the `f` flag, because assembler entries omit it.
Names that differ only in the anonymous-namespace hash agree. Wrong counts
include defects of the pre-existing packs. `--sig-base` also selected these packs
on the five probes checked.

[user-library-evidence.json](user-library-evidence.json) holds input, map and
pack hashes, per-pack counts, the results of the previous revision and every
timing sample.

### Held-out builds

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.86.0 | x64 | 1587 | 1074 / 1116 | 70% | 3 / 3 | 0 | 18 |
| Boost 1.86.0 | x86 | 2023 | 861 / 906 | 45% | 1 / 1 | 0 | 123 |
| Lua 5.4.9 ClangCL | x64 | 719 | 42 / 516 | 72% | 0 / 0 | 0 | 0 |
| Lua 5.4.9 ClangCL | x86 | 751 | 27 / 490 | 65% | 0 / 0 | 0 | 0 |
| OpenSSL 3.5.5 | x64 | 10255 | 720 / 1309 | 13% | 4 / 6 | 2 | 5 |
| OpenSSL 3.5.5 | x86 | 10337 | 678 / 2843 | 28% | 14 / 7 | 3 | 45 |
| curl 8.11.0 | x64 | 2030 | 708 / 1527 | 75% | 2 / 2 | 1 | 2 |
| curl 8.11.0 | x86 | 2298 | 666 / 1456 | 63% | 1 / 2 | 1 | 19 |
| Lua 5.0.3 `/O1` | x64 | 1709 | 884 / 929 | 54% | 0 / 0 | 0 | 2 |
| Lua 5.0.3 `/O1` | x86 | 1917 | 825 / 830 | 43% | 1 / 1 | 0 | 29 |
| Lua 5.4.6 | x64 | 1937 | 859 / 1383 | 71% | 0 / 2 | 2 | 1 |
| Lua 5.4.6 | x86 | 2082 | 794 / 1305 | 63% | 0 / 2 | 2 | 16 |
| protobuf 3.21.11 | x86 | 6701 | 641 / 1747 | 26% | 28 / 26 | 0 | 19 |

All 11 mismatches from these packs look like one routine renamed between
releases of the same library; they are still counted as wrong. The previous revision had
66 mismatches on these probes. Held-out OpenSSL 3.5.5 on x64 gains far
less than on x86.

- heldopenssl-x64: `print_gens` for `OSSL_GENERAL_NAMES_print`
- heldopenssl-x64: `policy_node_match` for `ossl_policy_node_match`
- heldopenssl-x86: `_a2i_ipadd` for `_ossl_a2i_ipadd`
- heldopenssl-x86: `_gf_mulw_unsigned` for `_ossl_gf_mulw_unsigned`
- heldopenssl-x86: `_curve448_scalar_add` for `_ossl_curve448_scalar_add`
- heldsrccurl-x64: `dynhds_add_custom` for `Curl_dynhds_add_custom`
- heldsrccurl-x86: `_dynhds_add_custom` for `_Curl_dynhds_add_custom`
- heldsrclua54-x64: `tryfuncTM` for `luaD_tryfuncTM`
- heldsrclua54-x64: `exp2RK` for `luaK_exp2RK`
- heldsrclua54-x86: `_tryfuncTM` for `_luaD_tryfuncTM`
- heldsrclua54-x86: `_codeAsBx` for `_luaK_codeAsBx`

### Same-library compatibility

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.87.0 | x64 | 1587 | 1074 / 1118 | 70% | 3 / 3 | 0 | 18 |
| Boost 1.87.0 | x86 | 2023 | 861 / 906 | 45% | 1 / 1 | 0 | 123 |
| curl 7.53.0 + OpenSSL 1.1.0 | x64 | 6161 | 749 / 3648 | 59% | 1 / 1 | 0 | 5 |
| curl 7.53.0 + OpenSSL 1.1.0 | x86 | 6203 | 706 / 3436 | 55% | 12 / 1 | 0 | 35 |
| Lua 5.5.1 ClangCL | x64 | 759 | 42 / 571 | 75% | 0 / 0 | 0 | 0 |
| Lua 5.5.1 ClangCL | x86 | 791 | 27 / 539 | 68% | 0 / 0 | 0 | 0 |
| OpenSSL 3.5.9 | arm64 | 9603 | 518 / 5035 | 52% | 14 / 13 | 0 | 19 |
| OpenSSL 3.5.9 | x64 | 10233 | 722 / 5514 | 54% | 29 / 6 | 0 | 6 |
| OpenSSL 3.5.9 | x86 | 10361 | 678 / 5074 | 49% | 14 / 3 | 0 | 36 |
| protobuf 6.33.4.2 | x64 | 217 | 60 / 116 | 53% | 0 / 0 | 0 | 1 |
| curl 8.11.1 | x64 | 2032 | 708 / 1538 | 76% | 2 / 1 | 0 | 2 |
| curl 8.11.1 | x86 | 2301 | 666 / 1468 | 64% | 1 / 1 | 0 | 19 |
| Lua 5.0.3 | x64 | 1672 | 882 / 1236 | 74% | 0 / 0 | 0 | 2 |
| Lua 5.0.3 | x86 | 1801 | 830 / 1164 | 65% | 1 / 1 | 0 | 18 |
| Lua 5.4.7 | x64 | 1940 | 859 / 1434 | 74% | 0 / 0 | 0 | 1 |
| Lua 5.4.7 | x86 | 2081 | 793 / 1354 | 65% | 0 / 0 | 0 | 16 |
| protobuf 3.21.12 | x86 | 6701 | 641 / 1747 | 26% | 28 / 26 | 0 | 19 |

### Unrelated programs

21 programs without these libraries, built with
`scripts/Build-ValidationProbes.ps1` or as an empty `main`. Mismatches from
these packs fell from 101 in the previous revision to 0.

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| empty main | arm64 | 436 | 261 / 261 | 60% | 0 / 0 | 0 | 6 |
| empty main | x64 | 541 | 399 / 399 | 74% | 0 / 0 | 0 | 0 |
| empty main | x86 | 628 | 346 / 346 | 55% | 0 / 0 | 0 | 5 |
| vs2022 mfc-mt-o2 | arm64 | 9939 | 6364 / 6364 | 64% | 0 / 0 | 0 | 229 |
| vs2022 mt-o2 | arm64 | 893 | 625 / 625 | 70% | 0 / 0 | 0 | 14 |
| vs2022 mtd-od | arm64 | 1862 | 1159 / 1159 | 62% | 1 / 1 | 0 | 153 |
| vs2022 mfc-mt-o2 | x64 | 9944 | 6203 / 6203 | 62% | 0 / 0 | 0 | 91 |
| vs2022 mt-o2 | x64 | 1113 | 865 / 865 | 78% | 0 / 0 | 0 | 3 |
| vs2022 mtd-od | x64 | 2130 | 1128 / 1128 | 53% | 2 / 2 | 0 | 162 |
| vs2022 mfc-mt-o2 | x86 | 12079 | 6365 / 6365 | 53% | 0 / 0 | 0 | 245 |
| vs2022 mt-o2 | x86 | 1225 | 732 / 732 | 60% | 0 / 0 | 0 | 16 |
| vs2022 mtd-od | x86 | 2039 | 1062 / 1062 | 52% | 6 / 6 | 0 | 180 |
| vs2026 mfc-mt-o2 | arm64 | 9418 | 2483 / 2483 | 26% | 12 / 12 | 0 | 279 |
| vs2026 mt-o2 | arm64 | 892 | 565 / 565 | 63% | 0 / 0 | 0 | 12 |
| vs2026 mtd-od | arm64 | 1884 | 1153 / 1153 | 61% | 3 / 3 | 0 | 156 |
| vs2026 mfc-mt-o2 | x64 | 9937 | 3319 / 3319 | 33% | 0 / 0 | 0 | 122 |
| vs2026 mt-o2 | x64 | 1095 | 728 / 728 | 66% | 0 / 0 | 0 | 5 |
| vs2026 mtd-od | x64 | 2134 | 1112 / 1112 | 52% | 2 / 2 | 0 | 165 |
| vs2026 mfc-mt-o2 | x86 | 12068 | 3862 / 3862 | 32% | 2 / 2 | 0 | 279 |
| vs2026 mt-o2 | x86 | 1208 | 674 / 674 | 56% | 1 / 1 | 0 | 14 |
| vs2026 mtd-od | x86 | 2033 | 1045 / 1045 | 51% | 7 / 7 | 0 | 183 |

### MinGW and Mach-O

GNU maps list public symbols only. Candidates at unmapped addresses were
checked earlier against the source archives. These are
same-library compatibility tests; the Mach-O rows are from the first revision.

| Probe | Map/nm addresses | Correct candidates | Wrong candidates | Disputed |
| --- | ---: | ---: | ---: | ---: |
| mingw-curl-x64 | 1061 | 588 | 0 | 0 |
| mingw-curl-x86 | 957 | 573 | 5 | 0 |
| mingw-hello-x64 | 81 | 0 | 0 | 0 |
| mingw-hello-x86 | 70 | 0 | 0 | 0 |
| mingw-lua-x64 | 543 | 283 | 0 | 0 |
| mingw-lua-x86 | 515 | 292 | 0 | 0 |
| mingw-lua50-x64 | 335 | 190 | 0 | 0 |
| mingw-lua50-x86 | 314 | 187 | 0 | 0 |
| mingw-openssl-x64 | 7323 | 3458 | 0 | 0 |
| mingw-openssl-x86 | 7157 | 3053 | 0 | 7 |
| macOS Lua arm64 | 706 | 615 | 0 | 0 |
| macOS OpenSSL arm64 | 14639 | 8699 | 0 | 151 |
| macOS Boost arm64 | 204 | 140 | 0 | 1 |

The five wrong names on the MinGW curl x86 probe come from the existing
`supplemental-iclmat` and `supplemental-mccor` packs.

## Time and memory

Median of five alternating runs per side after one warmup, in separate
processes with a warm signature cache on a shared macOS arm64 host. Loaded
pattern bytes: x86 496 to 541 MB, x64 470 to 525 MB, arm64 247 to 260 MB.
These samples were taken before a filter correction that changed 134 lines.

| Probe | Wall s before / after | CPU s before / after | Peak RSS MiB before / after |
| --- | ---: | ---: | ---: |
| openssl-x64 | 0.27 / 0.29 | 0.36 / 0.43 | 591 / 658 |
| openssl-x86 | 0.43 / 0.50 | 0.56 / 0.63 | 701 / 753 |
| openssl-arm64 | 0.15 / 0.19 | 0.20 / 0.23 | 342 / 360 |
| srcprotobuf-x86 | 0.36 / 0.36 | 0.49 / 0.51 | 676 / 735 |
| vs2022-x64-mfc-mt-o2 | 0.37 / 0.36 | 0.43 / 0.45 | 582 / 649 |
| vs2022-x86-mfc-mt-o2 | 1.34 / 1.24 | 1.75 / 1.72 | 702 / 754 |
| vs2022-arm64-mfc-mt-o2 | 0.21 / 0.22 | 0.27 / 0.27 | 339 / 354 |

## Not measured

Per-stage timings, cold-cache runs and Windows or Linux hosts. Held-out builds
for ARM64, MinGW, Mach-O and protobuf x64. Same-byte wrapper, changed-constant
and missing-dependency fixtures specific to these packs.

## Remaining gaps

D3DX and Intel libm packs were not generated: the available import libraries
and DLLs produced no `sigmaker` lines.
