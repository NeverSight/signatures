# User-library signature coverage

These packs were generated from library objects with `neverd sigmaker`, folded
and settled against the existing signature directories, filtered, then read
back with `neverd sigmaker --verify`. Existing packs, including
`supplemental-bdsboost`, were kept. Each `<name>.sources.json` records the
source archive hashes and the lines each filter rule removed. Each source
names its archive in `library_file`, because `asset` is reserved for collected
release assets that `scripts/collect_signature_updates.py` requires.

## Packs

| Pack | Lines | Filtered out | Withdrawn | Source |
| --- | ---: | ---: | ---: | --- |
| `pe/arm/64/openssl-msvc.pat` | 24119 | 12487 | 0 | OpenSSL 3.5.5, 3.5.9 MSVC |
| `pe/x86/32/boost-msvc.pat` | 9662 | 25449 | 76 | Boost 1.62.0, 1.70.0 v140; 1.72.0 v142; 1.87.0 v143 |
| `pe/x86/32/libcurl-msvc.pat` | 3293 | 1079 | 11 | curl 7.53.0, 7.65.1, 7.88.1, 8.11.1 MSVC |
| `pe/x86/32/lua-win.pat` | 3931 | 1497 | 11 | Lua 5.4.8, 5.5.1 ClangCL; 5.0.3, 5.1.5, 5.3.6, 5.4.7 MSVC |
| `pe/x86/32/mingw-libcurl.pat` | 1062 | 180 | 0 | curl 8.11.1 MinGW-w64 |
| `pe/x86/32/mingw-lua.pat` | 591 | 85 | 1 | Lua 5.4.7 MinGW-w64 |
| `pe/x86/32/mingw-lua50.pat` | 368 | 28 | 0 | Lua 5.0.3 MinGW-w64 |
| `pe/x86/32/mingw-openssl.pat` | 5726 | 2188 | 0 | OpenSSL 3.0.16 MinGW-w64 |
| `pe/x86/32/openssl-msvc.pat` | 31766 | 15806 | 16 | OpenSSL 1.1.0g, 1.1.0l, 1.1.1s, 3.0.8, 3.0.16, 3.5.5, 3.5.9 MSVC |
| `pe/x86/32/protobuf-msvc.pat` | 4485 | 7599 | 8 | protobuf 2.6.1, 3.21.12 MSVC |
| `pe/x86/64/boost-msvc.pat` | 9772 | 25390 | 75 | Boost 1.62.0, 1.70.0 v140; 1.72.0 v142; 1.87.0 v143 |
| `pe/x86/64/libcurl-msvc.pat` | 3392 | 846 | 9 | curl 7.53.0, 7.65.1, 7.88.1, 8.11.1 MSVC |
| `pe/x86/64/lua-win.pat` | 4186 | 987 | 12 | Lua 5.4.8, 5.5.1 ClangCL; 5.0.3, 5.1.5, 5.3.6, 5.4.7 MSVC |
| `pe/x86/64/mingw-libcurl.pat` | 1029 | 196 | 0 | curl 8.11.1 MinGW-w64 |
| `pe/x86/64/mingw-lua.pat` | 579 | 99 | 1 | Lua 5.4.7 MinGW-w64 |
| `pe/x86/64/mingw-lua50.pat` | 357 | 38 | 1 | Lua 5.0.3 MinGW-w64 |
| `pe/x86/64/mingw-openssl.pat` | 5820 | 2360 | 0 | OpenSSL 3.0.16 MinGW-w64 |
| `pe/x86/64/openssl-msvc.pat` | 44610 | 19079 | 31 | OpenSSL 1.1.0g, 1.1.0l, 1.1.1s, 3.0.8, 3.0.16, 3.5.5, 3.5.9 MSVC |
| `pe/x86/64/protobuf-msvc.pat` | 10154 | 13723 | 17 | protobuf 2.6.1, 3.21.12, 6.33.4.2 MSVC |

The Mach-O packs are unchanged:

| Pack | Lines | Source |
| --- | ---: | --- |
| `macho/arm/64/homebrew-openssl.pat` | 9818 | OpenSSL 3.6.3 Homebrew arm64 |
| `macho/arm/64/homebrew-boost.pat` | 6127 | Boost 1.88.0 Homebrew arm64 |
| `macho/arm/64/macos-lua.pat` | 615 | Lua 5.4.7 macOS arm64 |

curl 7.65.1, 7.88.1 and 8.11.1, Lua 5.0.3, 5.1.5, 5.3.6 and 5.4.7, and
protobuf 3.21.12 were built from hash-pinned release archives with MSVC v143,
`/O2 /MT`. Lua 5.0.3 and 5.4.7 were also built with `/O1 /MT`. curl uses
Schannel and SSPI with no optional dependencies. The older Boost releases and
OpenSSL 3.0.8 and 3.5.5 come from NuGet static libraries.
`scripts/build_user_library_probes.py` rebuilds the sources and probes added
in the later revisions; `--legacy` selects the OpenSSL 1.1.0,
protobuf 2.6 and Boost 1.63 set.

Earlier revisions labeled the OpenSSL 1.1.1s libraries "1.1.0", which is the
version of the `openssl-native` NuGet package that ships them.

OpenSSL 1.1.0g comes from the `OpenSSL110g_Static_vc140_MD` NuGet package,
whose objects were built with Visual Studio 2013 (v120) despite its name.
OpenSSL 1.1.0l and protobuf 2.6.1 (`libprotobuf` and `libprotoc`) were built
from source with MSVC v143. The `protobuf-vc140` NuGet package adds a v140
`/MD` build of `libprotobuf` 2.6.1.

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

The last two rules read the unfolded `sigmaker` output of the same sources,
including the sources of earlier revisions. Settlement protects published
lines, so `--withdraw-conflicts` removes a published line of the same pack
when a newly added source gives its exact bytes another name. The same rule
applies between `mingw-lua` and `mingw-lua50`. The `extension` and
`legacy_extension` records of each manifest count these lines.

The probes before the first extension informed the choice of classes and
thresholds. Later revisions add no threshold. Withdrawing conflicts between the
two MinGW Lua packs was prompted by the held-out MinGW Lua 5.4.4 probe.

## OpenSSL 1.1.0 and protobuf 2.6

Measured as described under [earlier measurements](#earlier-measurements).
"Before" is revision `4d92798`. These measurements predate the
`unreal-ue5.9-module` packs. `--sig-base` selected these packs on the
four probes checked. [user-library-legacy-evidence.json](user-library-legacy-evidence.json)
holds hashes, per-probe counts and timing samples.

### Held-out builds

Correct candidates rose from 5623 to 9168 and mismatches from these packs
fell from 7 to 0. Boost 1.63.0 checks the unchanged Boost 1.62.0
coverage; `boost-msvc` names 92 functions on x64 and 92 on x86.

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs before / after | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.63.0 v140 | x64 | 3030 | 1124 / 1124 | 37% | 12 / 12 | 0 / 0 | 23 |
| Boost 1.63.0 v140 | x86 | 3915 | 902 / 902 | 23% | 3 / 3 | 0 / 0 | 129 |
| protobuf 2.6.0 | x64 | 2498 | 672 / 1226 | 49% | 21 / 18 | 2 / 0 | 3 |
| protobuf 2.6.0 | x86 | 3702 | 553 / 1066 | 29% | 23 / 21 | 1 / 0 | 17 |
| OpenSSL 1.1.0k | x64 | 4604 | 1156 / 2480 | 54% | 3 / 1 | 2 / 0 | 5 |
| OpenSSL 1.1.0k | x86 | 4678 | 1216 / 2370 | 51% | 9 / 1 | 2 / 0 | 32 |

### Same-library compatibility

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs before / after | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| protobuf 2.6.1 v143 | x64 | 2501 | 672 / 1233 | 49% | 21 / 18 | 2 / 0 | 3 |
| protobuf 2.6.1 v143 | x86 | 3705 | 553 / 1070 | 29% | 23 / 21 | 1 / 0 | 17 |
| protobuf 2.6.1 v140 | x64 | 2519 | 55 / 623 | 25% | 28 / 26 | 0 / 0 | 13 |
| protobuf 2.6.1 v140 | x86 | 2885 | 31 / 623 | 22% | 13 / 9 | 0 / 0 | 0 |
| OpenSSL 1.1.0g v120 | x64 | 4790 | 788 / 2703 | 56% | 2 / 1 | 1 / 0 | 5 |
| OpenSSL 1.1.0g v120 | x86 | 4902 | 925 / 2594 | 53% | 9 / 1 | 2 / 0 | 32 |
| OpenSSL 1.1.0l | x64 | 4608 | 1161 / 2544 | 55% | 3 / 1 | 2 / 0 | 5 |
| OpenSSL 1.1.0l | x86 | 4682 | 1222 / 2425 | 52% | 9 / 1 | 2 / 0 | 32 |

### Earlier and unrelated probes

On the 66 earlier x86 and x64 library probes, correct candidates went from
111444 to 111430 and mismatches from these packs from 15 to 15. The
18 unrelated x86 and x64 programs kept 31399 correct candidates and
0 mismatches from these packs.

### Time and memory

Same method as below. Loaded pattern bytes: x86 567 to 575 MB, x64 573 to 583 MB.

| Probe | Wall s before / after | CPU s before / after | Peak RSS MiB before / after |
| --- | ---: | ---: | ---: |
| heldssl110k-x64 | 0.25 / 0.28 | 0.44 / 0.44 | 690 / 698 |
| heldssl110k-x86 | 0.37 / 0.39 | 0.60 / 0.61 | 767 / 770 |
| heldpb260-x64 | 0.24 / 0.24 | 0.39 / 0.39 | 673 / 684 |
| heldpb260-x86 | 0.31 / 0.31 | 0.50 / 0.54 | 755 / 764 |
| vs2022-x64-mfc-mt-o2 | 0.42 / 0.42 | 0.58 / 0.57 | 696 / 719 |
| vs2022-x86-mfc-mt-o2 | 1.54 / 1.55 | 2.09 / 2.12 | 779 / 788 |

## Homebrew bottles on macOS arm64

The unchanged Mach-O packs, measured against other releases of the same
Homebrew bottles. Mismatch columns count only these packs.

| Probe | Symbol addresses | Correct candidates | Mismatched candidates | Correct automatic | Mismatched automatic |
| --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL 3.6.1 bottle | 14621 | 7948 | 1 | 4833 | 0 |
| OpenSSL 3.6.4 bottle | 14645 | 8190 | 0 | 5046 | 0 |
| OpenSSL 3.6.3 bottle (same library) | 14639 | 8699 | 0 | 5302 | 0 |
| OpenSSL 3.6.2 local `no-shared` build | 14200 | 2859 | 47 | 2062 | 0 |
| Boost 1.87.0 bottle | 1044 | 333 | 0 | 26 | 0 |
| Boost 1.88.0 bottle (same library) | 1044 | 333 | 0 | 26 | 0 |

The one mismatch on a bottle is a renumbered `.cold` fragment. The lower
coverage and most mismatches of the local build come from its different build
configuration. Dropping `.cold` fragments, lines under 20 to 36 stated bytes,
or routines that share bytes each cost hundreds of correct candidates on the
bottles, so the packs stay unfiltered.

## Earlier measurements


Matching used `neverd sigs --json --no-debug --no-symtab --no-map` over the
whole architecture directory. "Before" is revision `3fdfb37`, which already
contains these packs. Counts are preferred candidates settled by
`scripts/evaluate_probes.py`; no address on the MSVC probes received an
automatic name. MSVC map symbols in the code section count as truth even
without the `f` flag, because assembler entries omit it. Names that differ
only in the anonymous-namespace hash or in the release number of Boost's
`re_detail_<version>` namespace agree. Wrong counts include defects of the
pre-existing packs. `--sig-base` also selected these packs on the six probes
checked.

[user-library-extension-evidence.json](user-library-extension-evidence.json)
holds input, map and pack hashes, per-pack counts and every timing sample.

#### Held-out builds

Across 34 probes, correct candidates rose from 44597 to 54567 and
mismatches from these packs fell from 73 to 15. OpenSSL 3.5.5 and Lua
5.0.3 `/O1` were held out before and are now training builds. Withdrawn lines
cost a few correct names on older probes.

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs before / after | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.86.0 | x64 | 1587 | 1116 / 1116 | 70% | 3 / 3 | 0 / 0 | 18 |
| Boost 1.86.0 | x86 | 2023 | 906 / 903 | 45% | 1 / 1 | 0 / 0 | 123 |
| Boost 1.71.0 v140 | x64 | 3157 | 1042 / 1144 | 36% | 21 / 16 | 0 / 0 | 22 |
| Boost 1.71.0 v140 | x86 | 4039 | 820 / 936 | 23% | 8 / 4 | 4 / 0 | 129 |
| Boost 1.73.0 v142 | x64 | 2413 | 1052 / 1114 | 46% | 13 / 10 | 0 / 0 | 19 |
| Boost 1.73.0 v142 | x86 | 3200 | 834 / 873 | 27% | 7 / 4 | 3 / 0 | 119 |
| curl 7.65.3 | x64 | 1562 | 744 / 983 | 63% | 3 / 1 | 1 / 0 | 2 |
| curl 7.65.3 | x86 | 1809 | 679 / 923 | 51% | 1 / 0 | 1 / 0 | 18 |
| curl 7.88.0 | x64 | 1657 | 818 / 1023 | 62% | 5 / 1 | 4 / 0 | 2 |
| curl 7.88.0 | x86 | 1906 | 762 / 960 | 50% | 5 / 0 | 5 / 0 | 19 |
| Lua 5.4.9 ClangCL | x64 | 719 | 516 / 516 | 72% | 0 / 0 | 0 / 0 | 0 |
| Lua 5.4.9 ClangCL | x86 | 751 | 490 / 490 | 65% | 0 / 0 | 0 / 0 | 0 |
| Lua 5.0.2 `/O1` | x64 | 1708 | 929 / 1229 | 72% | 0 / 0 | 0 / 0 | 2 |
| Lua 5.0.2 `/O1` | x86 | 1916 | 830 / 1136 | 59% | 1 / 1 | 0 / 0 | 28 |
| Lua 5.1.4 | x64 | 1789 | 947 / 1278 | 71% | 4 / 0 | 4 / 0 | 2 |
| Lua 5.1.4 | x86 | 1948 | 881 / 1182 | 61% | 7 / 1 | 6 / 0 | 18 |
| Lua 5.3.5 | x64 | 1834 | 976 / 1318 | 72% | 5 / 0 | 5 / 0 | 1 |
| Lua 5.3.5 | x86 | 1963 | 897 / 1221 | 62% | 4 / 0 | 4 / 0 | 16 |
| Lua 5.4.4 `/O1` | x64 | 1991 | 914 / 1368 | 69% | 0 / 4 | 0 / 4 | 1 |
| Lua 5.4.4 `/O1` | x86 | 2262 | 804 / 1308 | 58% | 0 / 2 | 0 / 2 | 26 |
| protobuf 3.21.9 | x64 | 4536 | 809 / 1923 | 42% | 27 / 23 | 1 / 0 | 11 |
| protobuf 3.21.9 | x86 | 6701 | 1747 / 1747 | 26% | 26 / 26 | 0 / 0 | 19 |
| curl 8.11.0 | x64 | 2030 | 1527 / 1520 | 75% | 2 / 2 | 1 / 1 | 2 |
| curl 8.11.0 | x86 | 2298 | 1456 / 1448 | 63% | 2 / 2 | 1 / 1 | 19 |
| Lua 5.4.6 | x64 | 1937 | 1383 / 1385 | 72% | 2 / 2 | 2 / 2 | 1 |
| Lua 5.4.6 | x86 | 2082 | 1305 / 1305 | 63% | 2 / 2 | 2 / 2 | 16 |
| protobuf 3.21.11 | x86 | 6701 | 1747 / 1747 | 26% | 26 / 26 | 0 / 0 | 19 |
| OpenSSL 1.1.1t | x64 | 5234 | 2967 / 2959 | 57% | 1 / 1 | 0 / 0 | 5 |
| OpenSSL 1.1.1t | x86 | 5270 | 2778 / 2778 | 53% | 1 / 1 | 0 / 0 | 34 |
| OpenSSL 3.0.13 | x64 | 8068 | 2849 / 3456 | 43% | 11 / 2 | 9 / 0 | 5 |
| OpenSSL 3.0.13 | x86 | 8042 | 2697 / 3329 | 41% | 9 / 5 | 4 / 0 | 38 |
| OpenSSL 3.5.3 | x64 | 10320 | 1928 / 3270 | 32% | 14 / 5 | 11 / 2 | 5 |
| OpenSSL 3.5.3 | x86 | 10320 | 2629 / 3368 | 33% | 9 / 5 | 5 / 1 | 43 |
| OpenSSL 3.5.4 v142 | arm64 | 9571 | 1818 / 3311 | 35% | 32 / 32 | 0 / 0 | 20 |

All 15 remaining mismatches from these packs look like one routine renamed
between releases of the same library; they are still counted as wrong.

- heldlua54o1-x64: `freeCI` for `luaE_freeCI`
- heldlua54o1-x64: `io_remove` for `os_remove`
- heldlua54o1-x64: `tryfuncTM` for `luaD_tryfuncTM`
- heldlua54o1-x64: `exp2RK` for `luaK_exp2RK`
- heldlua54o1-x86: `_freeCI` for `_luaE_freeCI`
- heldlua54o1-x86: `_tryfuncTM` for `_luaD_tryfuncTM`
- heldsrccurl-x64: `dynhds_add_custom` for `Curl_dynhds_add_custom`
- heldsrccurl-x86: `_dynhds_add_custom` for `_Curl_dynhds_add_custom`
- heldsrclua54-x64: `tryfuncTM` for `luaD_tryfuncTM`
- heldsrclua54-x64: `exp2RK` for `luaK_exp2RK`
- heldsrclua54-x86: `_tryfuncTM` for `_luaD_tryfuncTM`
- heldsrclua54-x86: `_codeAsBx` for `_luaK_codeAsBx`
- heldssl353-x64: `gf_mul` for `ossl_gf_mul`
- heldssl353-x64: `curve448_scalar_halve` for `ossl_curve448_scalar_halve`
- heldssl353-x86: `_gf_mul` for `_ossl_gf_mul`

#### Same-library compatibility

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs before / after | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.87.0 | x64 | 1587 | 1118 / 1118 | 70% | 3 / 3 | 0 / 0 | 18 |
| Boost 1.87.0 | x86 | 2023 | 906 / 903 | 45% | 1 / 1 | 0 / 0 | 123 |
| Boost 1.70.0 v140 | x64 | 3157 | 1042 / 1146 | 36% | 21 / 15 | 0 / 0 | 22 |
| Boost 1.70.0 v140 | x86 | 4039 | 820 / 937 | 23% | 8 / 4 | 4 / 0 | 129 |
| curl 7.53.0 + OpenSSL 1.1.1s | x64 | 6161 | 3648 / 3634 | 59% | 1 / 1 | 0 / 0 | 5 |
| curl 7.53.0 + OpenSSL 1.1.1s | x86 | 6203 | 3436 / 3428 | 55% | 1 / 1 | 0 / 0 | 35 |
| curl 7.65.1 | x64 | 1557 | 744 / 1189 | 76% | 3 / 1 | 1 / 0 | 2 |
| curl 7.65.1 | x86 | 1804 | 679 / 1127 | 62% | 1 / 0 | 1 / 0 | 18 |
| curl 7.88.1 | x64 | 1657 | 818 / 1253 | 76% | 5 / 1 | 4 / 0 | 2 |
| curl 7.88.1 | x86 | 1906 | 763 / 1182 | 62% | 5 / 0 | 5 / 0 | 19 |
| Lua 5.5.1 ClangCL | x64 | 759 | 571 / 571 | 75% | 0 / 0 | 0 / 0 | 0 |
| Lua 5.5.1 ClangCL | x86 | 791 | 539 / 539 | 68% | 0 / 0 | 0 / 0 | 0 |
| Lua 5.0.3 `/O1` | x64 | 1709 | 929 / 1249 | 73% | 0 / 0 | 0 / 0 | 2 |
| Lua 5.0.3 `/O1` | x86 | 1917 | 830 / 1150 | 60% | 1 / 1 | 0 / 0 | 28 |
| Lua 5.1.5 | x64 | 1789 | 947 / 1291 | 72% | 4 / 0 | 4 / 0 | 2 |
| Lua 5.1.5 | x86 | 1948 | 881 / 1192 | 61% | 7 / 1 | 6 / 0 | 18 |
| Lua 5.3.6 | x64 | 1834 | 977 / 1329 | 72% | 5 / 0 | 5 / 0 | 1 |
| Lua 5.3.6 | x86 | 1963 | 898 / 1232 | 63% | 4 / 0 | 4 / 0 | 16 |
| Lua 5.4.7 `/O1` | x64 | 1996 | 922 / 1455 | 73% | 0 / 0 | 0 / 0 | 1 |
| Lua 5.4.7 `/O1` | x86 | 2263 | 804 / 1376 | 61% | 0 / 0 | 0 / 0 | 25 |
| OpenSSL 3.5.9 | arm64 | 9603 | 5035 / 5035 | 52% | 13 / 13 | 0 / 0 | 19 |
| OpenSSL 3.5.9 | x64 | 10233 | 5514 / 5514 | 54% | 6 / 6 | 0 / 0 | 6 |
| OpenSSL 3.5.9 | x86 | 10361 | 5074 / 5074 | 49% | 3 / 3 | 0 / 0 | 36 |
| protobuf 3.21.12 | x64 | 4536 | 809 / 1929 | 43% | 27 / 23 | 1 / 0 | 10 |
| protobuf 6.33.4.2 | x64 | 217 | 116 / 116 | 53% | 0 / 0 | 0 / 0 | 1 |
| curl 8.11.1 | x64 | 2032 | 1538 / 1531 | 75% | 1 / 1 | 0 / 0 | 2 |
| curl 8.11.1 | x86 | 2301 | 1468 / 1460 | 63% | 1 / 1 | 0 / 0 | 19 |
| Lua 5.0.3 | x64 | 1672 | 1236 / 1231 | 74% | 0 / 0 | 0 / 0 | 2 |
| Lua 5.0.3 | x86 | 1801 | 1164 / 1159 | 64% | 1 / 1 | 0 / 0 | 18 |
| Lua 5.4.7 | x64 | 1940 | 1434 / 1429 | 74% | 0 / 0 | 0 / 0 | 1 |
| Lua 5.4.7 | x86 | 2081 | 1354 / 1349 | 65% | 0 / 0 | 0 / 0 | 16 |
| protobuf 3.21.12 | x86 | 6701 | 1747 / 1747 | 26% | 26 / 26 | 0 / 0 | 19 |
| OpenSSL 3.5.5 | x64 | 10255 | 1309 / 5313 | 52% | 6 / 4 | 2 / 0 | 5 |
| OpenSSL 3.5.5 | x86 | 10336 | 2843 / 5035 | 49% | 7 / 3 | 3 / 0 | 36 |

#### Unrelated programs

27 programs without these libraries, built with
`scripts/Build-ValidationProbes.ps1` or as an empty `main`. The VS 2019 (v142)
probes omit MFC, which that toolset installation lacked. These packs produced
0 mismatches.

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs before / after | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| empty main | arm64 | 436 | 261 / 261 | 60% | 0 / 0 | 0 / 0 | 6 |
| empty main | x64 | 541 | 399 / 399 | 74% | 0 / 0 | 0 / 0 | 0 |
| empty main | x86 | 628 | 346 / 346 | 55% | 0 / 0 | 0 / 0 | 5 |
| vs2019 mt-o2 | arm64 | 853 | 602 / 602 | 71% | 0 / 0 | 0 / 0 | 10 |
| vs2019 mtd-od | arm64 | 1715 | 1117 / 1117 | 65% | 1 / 1 | 0 / 0 | 144 |
| vs2019 mt-o2 | x64 | 927 | 770 / 770 | 83% | 0 / 0 | 0 / 0 | 6 |
| vs2019 mtd-od | x64 | 1846 | 1070 / 1070 | 58% | 1 / 1 | 0 / 0 | 150 |
| vs2019 mt-o2 | x86 | 1218 | 702 / 702 | 58% | 0 / 0 | 0 / 0 | 20 |
| vs2019 mtd-od | x86 | 1988 | 1017 / 1017 | 51% | 13 / 13 | 0 / 0 | 185 |
| vs2022 mfc-mt-o2 | arm64 | 9939 | 6364 / 6364 | 64% | 0 / 0 | 0 / 0 | 229 |
| vs2022 mt-o2 | arm64 | 893 | 625 / 625 | 70% | 0 / 0 | 0 / 0 | 14 |
| vs2022 mtd-od | arm64 | 1862 | 1159 / 1159 | 62% | 1 / 1 | 0 / 0 | 153 |
| vs2022 mfc-mt-o2 | x64 | 9944 | 6203 / 6203 | 62% | 0 / 0 | 0 / 0 | 91 |
| vs2022 mt-o2 | x64 | 1113 | 865 / 865 | 78% | 0 / 0 | 0 / 0 | 3 |
| vs2022 mtd-od | x64 | 2130 | 1128 / 1128 | 53% | 2 / 2 | 0 / 0 | 162 |
| vs2022 mfc-mt-o2 | x86 | 12079 | 6365 / 6365 | 53% | 0 / 0 | 0 / 0 | 245 |
| vs2022 mt-o2 | x86 | 1225 | 732 / 732 | 60% | 0 / 0 | 0 / 0 | 16 |
| vs2022 mtd-od | x86 | 2039 | 1062 / 1062 | 52% | 6 / 6 | 0 / 0 | 180 |
| vs2026 mfc-mt-o2 | arm64 | 9418 | 2483 / 2483 | 26% | 12 / 12 | 0 / 0 | 279 |
| vs2026 mt-o2 | arm64 | 892 | 565 / 565 | 63% | 0 / 0 | 0 / 0 | 12 |
| vs2026 mtd-od | arm64 | 1884 | 1153 / 1153 | 61% | 3 / 3 | 0 / 0 | 156 |
| vs2026 mfc-mt-o2 | x64 | 9937 | 3319 / 3319 | 33% | 0 / 0 | 0 / 0 | 122 |
| vs2026 mt-o2 | x64 | 1095 | 728 / 728 | 66% | 0 / 0 | 0 / 0 | 5 |
| vs2026 mtd-od | x64 | 2134 | 1112 / 1112 | 52% | 2 / 2 | 0 / 0 | 165 |
| vs2026 mfc-mt-o2 | x86 | 12068 | 3862 / 3862 | 32% | 2 / 2 | 0 / 0 | 279 |
| vs2026 mt-o2 | x86 | 1208 | 674 / 674 | 56% | 1 / 1 | 0 / 0 | 14 |
| vs2026 mtd-od | x86 | 2033 | 1045 / 1045 | 51% | 7 / 7 | 0 / 0 | 183 |

#### Held-out MinGW and Mach-O builds

These probes keep their symbol tables, which serve as truth and are ignored
during matching. The macOS OpenSSL probe was built locally, so its build
configuration differs from the Homebrew bottles behind the pack.

| Probe | Target | Symbol addresses | Correct | Wrong | From these packs | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Lua 5.4.4 | macOS arm64 | 669 | 508 | 4 | 3 | 2 |
| OpenSSL 3.6.2 | macOS arm64 | 14200 | 2859 | 48 | 47 | 244 |
| curl 8.11.0 | MinGW-w64 x64 | 1603 | 956 | 0 | 0 | 0 |
| curl 8.11.0 | MinGW-w64 x86 | 1500 | 947 | 5 | 0 | 0 |
| Lua 5.4.4 | MinGW-w64 x64 | 922 | 375 | 0 | 0 | 0 |
| Lua 5.4.4 | MinGW-w64 x86 | 888 | 385 | 0 | 0 | 0 |
| Lua 5.0.2 | MinGW-w64 x64 | 459 | 252 | 0 | 0 | 0 |
| Lua 5.0.2 | MinGW-w64 x86 | 429 | 251 | 0 | 0 | 0 |
| OpenSSL 3.0.15 | MinGW-w64 x64 | 10881 | 4890 | 0 | 0 | 0 |
| OpenSSL 3.0.15 | MinGW-w64 x86 | 10521 | 4461 | 0 | 0 | 7 |

The five wrong names on MinGW curl x86 come from `supplemental-iclmat` and
`supplemental-mccor`, and one on each macOS probe from `homebrew-zlib`. The
three macOS Lua mismatches are upstream renames. The macOS OpenSSL mismatches
are mostly wrappers and generated siblings with identical code; the Mach-O
packs are unfiltered. Applying the PE filter to `homebrew-openssl` in a trial
cut its mismatches from 47 to 11 but also cut correct candidates from 2859 to
1033, so the pack was left unchanged.

### Time and memory

Median of five alternating runs per side after one warmup, in separate
processes with a warm signature cache on a shared macOS arm64 host. Loaded
pattern bytes: x86 541 to 567 MB, x64 525 to 562 MB, arm64 260 to 271 MB.

| Probe | Wall s before / after | CPU s before / after | Peak RSS MiB before / after |
| --- | ---: | ---: | ---: |
| openssl-x64 | 0.29 / 0.33 | 0.47 / 0.48 | 656 / 700 |
| openssl-x86 | 0.48 / 0.48 | 0.70 / 0.71 | 752 / 777 |
| openssl-arm64 | 0.19 / 0.18 | 0.27 / 0.26 | 360 / 371 |
| srcprotobuf-x86 | 0.39 / 0.38 | 0.58 / 0.60 | 734 / 761 |
| vs2022-x64-mfc-mt-o2 | 0.38 / 0.35 | 0.50 / 0.52 | 655 / 700 |
| vs2022-x86-mfc-mt-o2 | 1.38 / 1.40 | 1.95 / 2.00 | 752 / 782 |
| vs2022-arm64-mfc-mt-o2 | 0.22 / 0.22 | 0.30 / 0.30 | 354 / 366 |

### Previous revision

These measurements compare the previous revision with the tree before these
packs existed.

#### Measurements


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

##### Held-out builds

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

##### Same-library compatibility

| Probe | Arch | Library addresses | Correct before / after | Coverage | Wrong before / after | From these packs | Disputed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boost 1.87.0 | x64 | 1587 | 1074 / 1118 | 70% | 3 / 3 | 0 | 18 |
| Boost 1.87.0 | x86 | 2023 | 861 / 906 | 45% | 1 / 1 | 0 | 123 |
| curl 7.53.0 + OpenSSL 1.1.1s | x64 | 6161 | 749 / 3648 | 59% | 1 / 1 | 0 | 5 |
| curl 7.53.0 + OpenSSL 1.1.1s | x86 | 6203 | 706 / 3436 | 55% | 12 / 1 | 0 | 35 |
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

##### Unrelated programs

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

##### MinGW and Mach-O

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

#### Time and memory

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
for OpenSSL 1.1.0 with v120 and protobuf 2.6 with v140. Same-byte wrapper,
changed-constant and missing-dependency fixtures specific to these packs.

## Remaining gaps

D3DX and Intel libm packs were not generated: the available import libraries
and DLLs produced no `sigmaker` lines. The `openssl-vc140-static-32_64` 1.1.0
package was left out because its x64 library is an OpenSSL 1.1.1 development
snapshot.
