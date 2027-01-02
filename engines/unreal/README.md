# Unreal Engine file and version database

This directory supports offline identification for
[NeverD #1026](https://github.com/NeverSight/NeverD/issues/1026) and
[#1027](https://github.com/NeverSight/NeverD/issues/1027). The Python tool
uses only the standard library and reads local files independently. It does
not load modules or change NeverD's automatic native signature selection.

## Query

Run from the signatures repository root with Python 3.10 or later.

```sh
python3 scripts/unreal_db.py package 5 1018
python3 scripts/unreal_db.py package 4 519
python3 scripts/unreal_db.py sha256 b1b0b588015bb9bd8010ae14d337e21f51462017ab7065d2a0e58e23d2dfbeb2
python3 scripts/unreal_db.py symbol ProcessEvent
python3 scripts/unreal_db.py symbol GEngine
python3 scripts/unreal_db.py symbol world_to_screen
python3 scripts/unreal_db.py file /path/to/Build.version /path/to/module.dll /path/to/example.uasset
python3 -m unittest discover -s scripts/tests -p 'test_unreal*.py' -v
```

The first query returns 5.7, 5.8 and 5.9. The second returns 4.26 with a
dispute. The digest identifies one editor module reporting 4.27.2.0. A
`file` query returns an array in argument order. The JSON status is the
result. A successful query can return `unknown`.

## Epic sample builds

[sample-inputs.json](sample-inputs.json) pins two source inputs per snapshot.
The UE 4.26 fixture is the C++ Third Person template. The UE 5.4–5.9 fixtures
use [Lyra](https://dev.epicgames.com/documentation/en-us/unreal-engine/lyra-sample-game-in-unreal-engine).
These are project descriptors and game target rules. The same descriptor
occurs in 5.4 and 5.5, so a descriptor alone cannot establish a version.

Use a trusted, prepared source checkout of [Unreal Engine](https://github.com/UnrealEngine/UnrealEngine)
with the corresponding sample at the paths listed in the input catalog.
Follow Epic's setup steps for that checkout, including the host SDK and
engine dependencies. The input reference is a commit for the two sample
files. It does not identify all files in a local checkout. The check reads
the engine series from `Engine/Build/Build.version` and compares both sample
files after normalizing CRLF. It does not validate the full toolchain.

```sh
python3 scripts/unreal_sample.py check /path/to/UnrealEngine --series 5.9
python3 scripts/unreal_sample.py build /path/to/UnrealEngine --series 5.9 --configuration Development --output lyra-dev.json
python3 scripts/unreal_sample.py match lyra-dev.json /path/to/built/game
```

The build command runs the checkout's own build script and target rules on
Linux or Windows. Run it only on trusted inputs. It requests a game target
in Development or Shipping configuration. It does not cook assets, launch
the game or produce a playable package. Lyra's playable content is a
separate download via Fab. Template builds may require project setup for
the selected revision. This workflow has been tested with synthetic
receipts. No real build is claimed by this catalog.

Use a clean build directory and a new output filename. The collector checks
the target, type, platform and configuration in the UBT receipt and requires
one changed executable listed as its launch product in the project output
folder. An up-to-date build with no changed output produces no record.
Successful builds produce a local JSON record with the exact file size,
SHA-256, architecture from the receipt, input hashes and receipt hash.
The match command compares one file to that record. Keep generated files
local until the build and provenance are reviewed. The shared fingerprint
table is unchanged.

### Object-file PAT generation

`scripts/unreal_pat.py` can build a local PAT file from the object files or
machine-code archives produced by an authorized Unreal build. It accepts MSVC
COFF `.obj`/`.lib` input and ELF or Mach-O `.o`/`.a` input. COFF input is
matched by the catalogued MSVC decorated-name prefixes; ELF input is matched
by the corresponding Itanium member-name prefixes for the same catalogued
global classes, including the `K` qualifier of const member functions. Mach-O
input uses the same Itanium spellings with the additional leading underscore
required by that platform. Select one intermediate build directory for one
target, platform and configuration; do not mix configurations. Scan it first:

```sh
python3 scripts/unreal_pat.py scan /path/to/UnrealEngine/Engine/Intermediate/Build/Win64/x64/UnrealEditor/Development
python3 scripts/unreal_pat.py scan /path/to/UnrealEngine/Engine/Intermediate/Build/Linux/x64/UnrealGame/Development
python3 scripts/unreal_pat.py generate /path/to/UnrealEngine/Engine/Intermediate/Build/Linux/x64/UnrealGame/Development \
  --sigmaker /path/to/neverd --output unreal-api.pat --catalog-only \
  --neverd-source /path/to/NeverD
python3 scripts/unreal_pat.py generate-globals /path/to/UnrealEngine/Engine/Intermediate/Build/Win64/x64/UnrealGame/Development \
  --sigmaker /path/to/neverd --output unreal-globals.pat \
  --neverd-source /path/to/NeverD
python3 scripts/unreal_pat.py generate-module /path/to/UnrealEngine/Engine/Intermediate/Build/Win64/x64/UnrealGame/Development \
  --sigmaker /path/to/neverd --output unreal-module.pat \
  --neverd-source /path/to/NeverD
```

The generator passes every object file containing a cataloged API definition
to a trusted NeverD `sigmaker`, folds duplicate byte claims and drops
ambiguous or covered ones with NeverD's tested signature builder, verifies
the resulting PAT with NeverD itself and writes `unreal-api.sources.json`
with input hashes, matched decorated names, coverage, collision counts and
missing symbols. When the executable is not inside a NeverD source checkout,
pass `--neverd-source /path/to/NeverD` so the same reviewed collision rules
are used. Without `--catalog-only`, all acceptable functions in those
containing objects are retained so direct references and collision evidence
keep their source context. Use `--require-all` when a build is expected to
cover the whole catalog. Missing entries commonly mean that the method was
inlined, compiled away, built with link-time code generation, dropped as
ambiguous byte evidence, or belongs to a module outside the selected
intermediates.

`generate-module` is broader: it passes every preserved `.obj`, `.lib`, `.o`
or `.a` below the selected single-configuration intermediate directory to
`sigmaker`, not just objects containing the small public API catalog. It is
intended for engine-module signature packs such as the preserved Core,
CoreUObject, Engine and UMG unity objects. The output can be large and should
be split with the repository's `<name>.partN.pat` convention when it exceeds
GitHub's recommended file-size limit. Use `--compact` with `--tail 0` for
broad multi-version coverage when reference annotations would make the pack
too large; curated API and global packs retain their stronger reference
evidence. Its source manifest records every input object hash so the pack
remains tied to one authorized build.

`merge-modules` accepts module PATs generated for separate engine versions
and runs the same collision settler across their union. Exact byte claims that
name different routines in different versions are dropped instead of becoming
ambiguous when the packs are loaded together. This merged pack is the intended
multi-version artifact; keep the per-version manifests as provenance inputs.

`generate-globals` uses COFF objects whose symbol tables define or reference
the catalogued globals `GEngine`, `GWorld`, `GUObjectArray` and
`GUObjectClusters`. It runs `sigmaker --contextual --data-references`, keeps
lines carrying a `&offset name` reference to one of those exact symbols,
settles collisions, verifies the result and writes matching source metadata.
This produces signatures for functions that address the global; the wildcarded
operand remains the location to resolve in a matched binary. It does not turn
the mutable global's initial bytes into a signature. UE5.9 has no exported
`GNames` variable: its FName pool is file-local `NamePoolData` behind
`GetNamePool()`/`GetNamePoolPostInit()`, so it is cataloged as internal data
and is not claimed as an exported-symbol match. When an object defines one of
those accessors or a cataloged exported FName anchor such as
`FNameDebugVisualizer::GetBlocks()` (which directly reads `NamePoolData`), the
generator passes its exact decorated name as a NeverD `--local-data-anchor`;
undefined references in downstream modules are not enough because NeverD must
read relocations inside the defining function body. Retained
`%offset relation` lines identify the anchor's object-local data
operand without inventing a cross-object `GNames` spelling.

A final linked DLL is not a valid PAT input even when it exports the same
names. Its machine code no longer marks every byte the linker rewrote, and
RIP-relative operands may need wildcards without appearing in the base
relocation table. NeverD's wildcard placement comes from object relocations;
inferring those bytes after linking would invent evidence. The public sample
DLLs cataloged here are therefore fingerprint/import/export evidence only,
not PAT sources. A generated PAT contains machine-code bytes derived from
Epic-licensed engine code; keep it local unless redistribution permission has
been separately confirmed.

## Public API reference

[public-api.json](public-api.json) is a documentation index. It can be
queried without opening an executable. Run from the repository root.

```sh
python3 scripts/unreal_db.py api ProcessEvent
python3 scripts/unreal_db.py api ProcessEvent --series 4.0
python3 scripts/unreal_db.py api UObject::ProcessEvent --coverage
python3 scripts/unreal_db.py api World2Screen --series 4.27
python3 scripts/unreal_db.py api FSceneView::WorldToScreen
python3 scripts/unreal_db.py api --series UE3/UDK
```

A bare method name includes all documented owners. A qualified name selects
one owner. Lookup ignores case and whitespace. `World2Screen` and `W2S` are
local search aliases for related projection operations. `WorldToScreen`
remains a literal method lookup. View screen space, view pixels, player
screen coordinates and widget coordinates are distinct groups. Inverse
transforms have separate names.

| Evidence | Scope |
| --- | --- |
| `public_header` | UE 5.9.0, the default. The pinned Epic revision supplies 30 declarations for 29 qualified names across eight types. Parameter order, names, types, explicit boolean defaults and method qualifiers are recorded as metadata. |
| `documented_name` | UE 4.27 and 5.0–5.8. Each observation records an owner and method from the linked edition of Epic documentation. Where available, a separate `development_snapshot` links to source metadata. |
| `development_header` | UE 4.0–4.26 and 5.0–5.8. The declaration is specific to a development commit with matching version macros. It makes no claim about a retail release or hotfix. |
| `udk_guide` | The UDK Canvas guide documents two UnrealScript methods. The guide does not establish a native declaration. |

[public-api-history.json](public-api-history.json) indexes 970 declaration
observations across 36 development revisions. For each observation the
`lines` map keys the one-based line by series. Each series pins its own
`Version.h` and header revision. The default path comes from the current
owner entry, with snapshot overrides for renamed headers. For example, the
4.0 snapshot uses `SceneManagement.h` for FSceneView. UE 4.27 has only
documentation here. Never substitute the declaration from a nearby series.

Use `--coverage` to see every release series in the inventory, including
gaps. `observed` means at least one matching name has a reference for that
series. `unverified` means this collection lacks evidence. It cannot tell
whether an API was absent. Public API coverage is partial, especially for
UE3 and shipped patch versions. No ABI, implementation, address or native match is
inferred. This index is independent of the file identification tables.

For updates, verify the snapshot against the source manifest in
`fingerprints.json`, check each public header at that revision and retain
overloads separately. Only add a historical observation after checking the
owner, method and version displayed on the cited Epic page. Keep the
original version-specific link. The header paths are relative to the
official repository root and line numbers are one-based.

## What a match means

| Status | Interpretation |
| --- | --- |
| `exact_file` | SHA-256 identifies a specific file in [fingerprints.json](fingerprints.json). Its metadata applies to that file alone. |
| `out_of_scope` | Exact match for an older UE1 or UE2 control. |
| `module_declaration` | The PE fixed file version agrees with the UE release branch in ProductVersion on major and minor. |
| `build_declaration` | A Build.version file declares a catalogued series. Zero changelist means unspecified. |
| `candidate` | One series has this serialization default in the current table. Other builds and custom forks remain possible. |
| `ambiguous` | A default is shared or the reference tables disagree. Keep all candidates. |
| `conflict` | The PE release branch disagrees with its fixed file version. |
| `export_prefix` | A PE export name begins with a catalogued MSVC class/name prefix. This is symbol evidence, not proof of one overload, ABI or machine-code identity. |
| `import_prefix` | A PE import name begins with a catalogued MSVC class/name prefix. This proves a module references the engine symbol through its import table; it does not mean the implementation is in that module. |
| `unknown` | No supported conclusion. Do not select the latest version. |

[symbols.json](symbols.json) records pinned official UE 5.9 declarations and
MSVC class/name prefixes for all 29 qualified native methods in the public API
catalog: event dispatch, projection, deprojection, pixel conversion, viewport,
canvas, HUD and widget-coordinate operations. It also records exact decorated
names for the exported globals `GEngine`, `GWorld`, `GUObjectArray` and
`GUObjectClusters`, plus the file-local `NamePoolData` storage used instead of
a UE5.9 `GNames` export. File inspection can report these declarations when a
PE export or import table contains the corresponding MSVC name. In official
sample game modules these records commonly appear as imports from engine DLLs;
that proves a reference, not ownership of the implementation. These records
cannot establish an executable ABI, identify functions or data in stripped
binaries, or authorize automatic names. Engine source and sample binaries are
not bundled. Generated UE5.9 PAT files live in the repository's format trees
and are separate evidence from these declaration records; NeverD CLI and GUI
integration remains separate.

## Evidence and limits

[The release inventory](../../docs/unreal-release-inventory.json) lists the
UDK family and 38 UE4/UE5 series. [serialization.json](serialization.json)
records defaults per source for 4.0–4.27 and 5.0–5.9. Keys beginning with
4 use FileVersionUE4 and keys beginning with 5 use FileVersionUE5.
The values describe the default parser choice for a series. Matching in the
opposite direction can produce multiple candidates.

* The sources map pins the exact revisions. Use UAssetAPI's two version
  enums, UEViewer's UE4 table and the generic branches of CUE4Parse's
  GetVersion. For 4.27 and 5.7–5.9 the latter uses enum defaults from
  the pinned ObjectVersion.cs. Cross-check 5.9 with Epic's current enum.
* For 4.26 UAssetAPI lists 519 while UEViewer and CUE4Parse give 522.
  One sampled asset contains 522 and a 4.26.2 record. Keep both values.
* The initial 14 positive records cover one UDK package, nine assets,
  three Windows x64 editor modules and an official UE 5.9 source manifest.
  The two older control packages share the Unreal file tag with UDK.
  A package version of 868 alone cannot establish UDK identity.
* The five assets with version records contain pairs of version declarations.
  The list preserves observed order in the first 4 KiB, with matching
  branch and version fields. Do not assume every record is the saving
  editor or transfer a declaration from an asset to a nearby module.
* Two modules from the same SurvivalGame revision report 4.27.2.0 and
  5.2.1.0. The ActionRoguelike module reports 5.8.4.0 without a UE branch.
  A numeric product version alone is intentionally inconclusive.

For unfamiliar files, the package reader handles little-endian standard
version prefixes (-2 through -9) and abstains on custom licensee values,
unversioned inputs and unsupported layouts. It does not validate an entire
package. The PE reader accepts one standard RT_VERSION resource with one
language and a consistent ProductVersion. Manifest input is limited to
64 KiB. ELF, Mach-O, APK and other containers have no generic reader here.
A renamed file retains its digest. A rebuilt file needs fresh evidence.

## Maintaining the database

1. Check the release inventory and pin supporting revisions. Record
   disagreements explicitly in the per-source columns. Include controls
   for overlapping values and unknown versions.
2. For an authorized file, run the file query to obtain SHA-256 and size.
   Use `git hash-object --no-filters /path/to/file` for the Git blob ID.
   Check both against the actual file at a commit-pinned source URL.
   Verify metadata independently before adding an entry to `files` or
   `controls`. Keep private inputs and artifacts out of the repository.
3. Run the tests above and query the original files again. Check exact
   results separately from generic declarations and import/export-prefix evidence.
   Track native product validation separately in the release inventory.

The tests use synthetic headers and pinned metadata. They need no network
or third-party assets. The original files remain subject to their own terms.
