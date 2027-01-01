# User-library signature coverage

These packs were generated from library objects with `neverd sigmaker`, folded
and settled against the existing signature directories, then read back with
`neverd sigmaker --verify`. Existing packs, including `supplemental-bdsboost`,
were kept.

Each `<name>.sources.json` records the source archive hashes. Files larger than
50 MB were not produced, so no pack is split into parts.

## Packs

| Pack | Lines | Source |
| --- | ---: | --- |
| `pe/x86/32/mingw-openssl.pat` | 7914 | OpenSSL 3.0.16 MinGW-w64 i686 |
| `pe/x86/64/mingw-openssl.pat` | 8180 | OpenSSL 3.0.16 MinGW-w64 x86_64 |
| `pe/x86/32/mingw-libcurl.pat` | 1242 | curl 8.11.1 MinGW-w64 i686 |
| `pe/x86/64/mingw-libcurl.pat` | 1225 | curl 8.11.1 MinGW-w64 x86_64 |
| `pe/x86/32/mingw-lua.pat` | 677 | Lua 5.4.7 MinGW-w64 i686 |
| `pe/x86/64/mingw-lua.pat` | 679 | Lua 5.4.7 MinGW-w64 x86_64 |
| `pe/x86/32/mingw-lua50.pat` | 396 | Lua 5.0.3 MinGW-w64 i686 |
| `pe/x86/64/mingw-lua50.pat` | 396 | Lua 5.0.3 MinGW-w64 x86_64 |
| `pe/x86/32/openssl-msvc.pat` | 27820 | OpenSSL 1.1.0, 3.0.16, 3.5.9 MSVC x86 |
| `pe/x86/64/openssl-msvc.pat` | 34259 | OpenSSL 1.1.0, 3.0.16, 3.5.9 MSVC x64 |
| `pe/arm/64/openssl-msvc.pat` | 20335 | OpenSSL 3.5.9 MSVC ARM64 |
| `pe/x86/32/libcurl-msvc.pat` | 869 | curl 7.53.0 MSVC x86 |
| `pe/x86/64/libcurl-msvc.pat` | 836 | curl 7.53.0 MSVC x64 |
| `pe/x86/32/lua-win.pat` | 1094 | Lua 5.4.8 and 5.5.1 ClangCL x86 |
| `pe/x86/64/lua-win.pat` | 1071 | Lua 5.4.8 and 5.5.1 ClangCL x64 |
| `pe/x86/32/boost-msvc.pat` | 9087 | Boost 1.87.0 MSVC v143 x86 |
| `pe/x86/64/boost-msvc.pat` | 9186 | Boost 1.87.0 MSVC v143 x64 |
| `pe/x86/64/protobuf-msvc.pat` | 12658 | protobuf 6.33.4.2 MSVC x64 |
| `macho/arm/64/homebrew-openssl.pat` | 9818 | OpenSSL 3.6.3 Homebrew arm64 |
| `macho/arm/64/homebrew-boost.pat` | 6127 | Boost 1.88.0 Homebrew arm64 |
| `macho/arm/64/macos-lua.pat` | 615 | Lua 5.4.7 macOS arm64 |

## Probe measurements

Matching used `neverd sigs --json --no-debug --no-symtab --no-map` and the
directory that contains both the previous packs and the new ones. Candidate
settlement follows `scripts/evaluate_probes.py`. GNU maps list public symbols;
unmapped candidate names were checked against the source archives and all of
them were present. x86 PE names were compared with the extra COFF underscore.

| Probe | Map/nm addresses | Correct candidates | Wrong candidates | Disputed |
| --- | ---: | ---: | ---: | ---: |
| MinGW OpenSSL x64 | 7323 | 4794 | 0 | 112 |
| MinGW OpenSSL x86 | 7157 | 4208 | 0 | 99 |
| MinGW curl x64 | 1061 | 726 | 0 | 0 |
| MinGW curl x86 | 957 | 693 | 5 | 0 |
| MinGW Lua 5.4 x64 | 543 | 334 | 0 | 12 |
| MinGW Lua 5.4 x86 | 515 | 327 | 0 | 12 |
| MinGW Lua 5.0 x64 | 335 | 211 | 0 | 0 |
| MinGW Lua 5.0 x86 | 314 | 202 | 0 | 0 |
| macOS Lua arm64 | 706 | 615 | 0 | 0 |
| macOS OpenSSL arm64 | 14639 | 8699 | 0 | 151 |
| macOS Boost arm64 | 204 | 140 | 0 | 1 |
| MinGW hello x64/x86 | CRT only | 0 | 0 | 0 |

The five wrong names on the MinGW curl x86 probe come from the existing
`supplemental-iclmat` and `supplemental-mccor` packs (`fabsd32` and
`_RTC_NumErrors`). The new curl pack did not add a wrong name.

`openssl-msvc` also matched 45 MinGW OpenSSL x64 addresses and 33 x86
addresses; every one of those names agreed with the MinGW image or its
archives. That is a cross-toolchain check, not a substitute for an MSVC-linked
probe.

These probes were built from the same libraries used to generate the MinGW and
Mach-O packs, so they measure compatibility rather than generalization to other
compiler releases. Native MSVC-linked probes for OpenSSL, curl, Lua, Boost and
protobuf were not run. ARM64 `openssl-msvc` was verified as a pattern file
only.

## Lines removed after collision checks

- Lua 5.0 MinGW lines shorter than 17 bytes, which named unrelated helpers.
- MinGW OpenSSL x64 `SCT_get_validation_status` (16 bytes), which named Lua 5.0
  `lua_gethookcount`.
- MinGW OpenSSL x86 `_BIO_f_readbuffer`, whose relocated `mov eax, imm; ret`
  matched Lua 5.0 `luaU_endianness`.

D3DX and Intel libm packs were not generated: the available import libraries
and DLLs produced no `sigmaker` lines.
