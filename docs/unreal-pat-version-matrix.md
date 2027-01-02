# Unreal PAT version matrix

This matrix tracks broad native module PAT coverage by minor engine series. Revisions are the final official patch release for each minor series where Epic publishes one. `blocked` means no lawful official object/source evidence has been identified, not that the series is being silently skipped.

Current integrated Win64 result: UE5.0–5.9 exact final-patch artifacts are generated, verified, collision-merged, and stored as `pe/x86/64/unreal-ue5-exact-{module,api,globals}`. The merged module pack has 304,168 lines in two split parts; the merged API pack has 176 lines; the merged globals pack has 10,458 lines in two split parts.

| Series | Release tag | Revision | Win64 status | Linux status | macOS status |
| --- | --- | --- | --- | --- | --- |
| UE3/UDK | not identified | not identified | blocked | not_applicable | not_applicable |
| 4.0 | 4.0.2-release | 488f3e727e5c02bbca9ba351ad26c39c5a5f150a | pending_toolchain_probe | pending | pending |
| 4.1 | 4.1.1-release | e0b4b20ae3e94b36f8b37d2fc5a7bb7c43ca2ff6 | pending_toolchain_probe | pending | pending |
| 4.2 | 4.2.1-release | a2a5e2711ea27d0ecaaca2527f39243c8aba6115 | pending_toolchain_probe | pending | pending |
| 4.3 | 4.3.1-release | 98a5131cc7c8cb4c10e9d9cbb14b2d04b9c76c27 | pending_toolchain_probe | pending | pending |
| 4.4 | 4.4.3-release | 0a12a71bad53db4947370c278f372cb4b407ed55 | pending_toolchain_probe | pending | pending |
| 4.5 | 4.5.1-release | 890cefeee330dec714271af1cd07969f0a60848e | pending_toolchain_probe | pending | pending |
| 4.6 | 4.6.1-release | a56889f061d0d897f4bc3f1736afb27a0bf10358 | toolchain_probe_running | pending | pending |
| 4.7 | 4.7.6-release | e607ba4d978c08a26e8e8e629dec0884bb161770 | pending_toolchain_probe | pending | pending |
| 4.8 | 4.8.3-release | d049f041989d62f6d6d4840d58e084a52f0558a9 | pending_toolchain_probe | pending | pending |
| 4.9 | 4.9.2-release | a27ad66f0a075f3b74ef8f68a4b2b0da4882425e | pending_toolchain_probe | pending | pending |
| 4.10 | 4.10.4-release | 82c6eea538307a7e5059086b9340a8f785e787d0 | pending_toolchain_probe | pending | pending |
| 4.11 | 4.11.2-release | c07c63dcdedb7e8ced9a81dfb864505d5db5afa3 | toolchain_probe_running | pending | pending |
| 4.12 | 4.12.5-release | a208e88e79be953f00b034ed4554276d5df70e95 | pending_toolchain_probe | pending | pending |
| 4.13 | 4.13.2-release | b0ab09624e14c9dcf58bb6c63ae4d880361403e7 | pending_toolchain_probe | pending | pending |
| 4.14 | 4.14.3-release | 0f251f67cbcda3832e640de58582e0ee915969cd | pending_toolchain_probe | pending | pending |
| 4.15 | 4.15.3-release | 1af04ab337a53d1c734bca4698f3a7b39fdc303f | toolchain_probe_running | pending | pending |
| 4.16 | 4.16.3-release | 534456f5a4f2898aeb8059118ee1c1a9fbe691eb | pending_toolchain_probe | pending | pending |
| 4.17 | 4.17.2-release | 8c46d0805b8efa845cc693b76030b7cab2796c0a | pending_toolchain_probe | pending | pending |
| 4.18 | 4.18.3-release | 0a14a8d537a31ecc77488ced41dbaa0166612ef8 | toolchain_probe_running | pending | pending |
| 4.19 | 4.19.2-release | b243bb66ce6eef74caac71282b566f1b39661e87 | pending_toolchain_probe | pending | pending |
| 4.20 | 4.20.3-release | 5e997dc7b5a4efb7f1be22fa8c4875c9c0034394 | pending_toolchain_probe | pending | pending |
| 4.21 | 4.21.2-release | 811c1ce579564fa92ecc22d9b70cbe9c8a8e4b9a | toolchain_probe_running | pending | pending |
| 4.22 | 4.22.3-release | 375ba9730e72bf85b383c07a5e4a7ba98774bcb9 | toolchain_probe_running | pending | pending |
| 4.23 | 4.23.1-release | 5677c544747daa1efc3b5ede31642176644518a6 | pending_toolchain_probe | pending | pending |
| 4.24 | 4.24.3-release | feeb3c7469e8e881cd4fb67dbcd830d6f94e5e8b | pending_toolchain_probe | pending | pending |
| 4.25 | 4.25.4-release | 2671f219561dbcebf9777275e5ff62c7f84668a8 | pending_toolchain_probe | pending | pending |
| 4.26 | 4.26.2-release | c3caf7b6bf12ae4c8e09b606f10a09776b4d1f38 | toolchain_probe_running | pending | pending |
| 4.27 | 4.27.2-release | d94b38ae3446da52224bedd2568c078f828b4039 | win64_exact_generated | pending | pending |
| 5.0 | 5.0.3-release | d9d435c9c280b99a6c679b517adedd3f4b02cfd7 | win64_exact_merged | pending | pending |
| 5.1 | 5.1.1-release | 5ca9da84c694c6eee288c30a547fcaa1a40aed9b | win64_exact_merged | pending | pending |
| 5.2 | 5.2.1-release | 463443057fb97f1af0d2951705324ce8818d2a55 | win64_exact_merged | pending | pending |
| 5.3 | 5.3.2-release | 072300df18a94f18077ca20a14224b5d99fee872 | win64_exact_merged | pending | pending |
| 5.4 | 5.4.4-release | 40eea367040d50aadd9f030ed5909fc890c159c2 | win64_exact_merged | pending | pending |
| 5.5 | 5.5.4-release | 2d53fcab0066b1f16dd956b227720841cad0f6f7 | win64_exact_merged | pending | pending |
| 5.6 | 5.6.1-release | 6978b63c8951e57d97048d8424a0bebd637dde1d | win64_exact_merged | pending | pending |
| 5.7 | 5.7.4-release | 260bb2e1c5610b31c63a36206eedd289409c5f11 | win64_exact_merged | pending | pending |
| 5.8 | 5.8.4-release | f45729c0b6f097038e72b52d366a62baeca3275b | win64_exact_merged | pending | pending |
| 5.9 | 5.9.0-release | 3eff67728f3af055923319b71972e86b39cc77bd | win64_exact_merged | pending | pending |


## UE3/UDK lawful evidence notes

Official Epic evidence currently establishes only these points:

- [Epic previous versions](https://www.unrealengine.com/previous-versions?lang=en): Epic is no longer shipping updates for UE3 or UDK and no longer supports UDK.
- [Epic UDK sunset announcement](https://forums.unrealengine.com/t/sunsetting-udk/80621): Epic stopped hosting UDK downloads in December 2016; existing copies may continue to be used under their terms.
- [UDN Getting Started](https://docs.unrealengine.com/udk/Three/GettingStartedEngine.html): UDK was the binary-only edition of Unreal Engine 3 and is no longer available for download.
- [UDK directory layout](https://docs.unrealengine.com/udk/Three/DirectoryLayout.html): Win32 and Win64 binaries were shipped with associated PDB files.

Those PDB+PE artifacts are not the relocatable object files used by the current UE4/UE5 pipeline. Treat UE3/UDK as blocked until either a lawful existing UDK installation is supplied and a PE/PDB extractor is implemented, or licensed UE3 object/source output is supplied. Leaked UE3 source is not acceptable evidence.

## Current blockers and fidelity limits

- UE3/UDK: no official public native object files or authorized UE3 source snapshot are present in the evidence set. Epic documents UDK as a binary-only UE3 distribution and says the download is no longer hosted; its Win32/Win64 binaries did ship with associated PDB files. A user-owned lawful UDK installation may therefore be usable in the future, but the current PAT pipeline still needs a PE/PDB-based extraction path; generating native module PATs today requires user-supplied licensed object/source output or implementation and validation of that extractor. Do not use leaked UE3 source.
- UE4.0–4.26: exact final-patch tags are pinned, but legacy hosted-runner toolchain probes are still in progress. UE4.27.2 Win64 is generated and verified locally but is not yet merged into a cross-version pack.
- UE4.6–4.10 do not have official updated dependency manifests in the identified release assets; their dependency reconstruction can only reuse live official CDN blobs when SHA-1 hashes match exactly.
- Legacy UE4 objects are built with modern hosted MSVC because era-correct VS2013/VS2015 C++ toolsets are not publicly available on the runners. They are official-source objects, but byte-level fidelity to era-correct compiler output is not guaranteed.
- Current broad module scope is Core, CoreUObject, Engine, and UMG where those modules exist; it is not yet every engine module.
- The compact merged module pack intentionally omits strong reference annotations for multi-version scalability. Curated API and global packs retain stronger evidence.
- UE5.9 macOS arm64/x64 and Linux x64 single-version packs are still transitional development-snapshot artifacts and are not represented by the exact Win64 UE5 merged pack.
