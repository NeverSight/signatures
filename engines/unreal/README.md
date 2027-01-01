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
python3 scripts/unreal_db.py symbol world_to_screen
python3 scripts/unreal_db.py file /path/to/Build.version /path/to/module.dll /path/to/example.uasset
python3 -m unittest discover -s scripts/tests -p 'test_unreal_db.py' -v
```

The first query returns 5.7, 5.8 and 5.9. The second returns 4.26 with a
dispute. The digest identifies one editor module reporting 4.27.2.0. A
`file` query returns an array in argument order. The JSON status is the
result. A successful query can return `unknown`.

## Public API reference

[public-api.json](public-api.json) is a documentation index. It can be
queried without opening an executable. Run from the repository root.

```sh
python3 scripts/unreal_db.py api ProcessEvent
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
| `documented_name` | UE 4.27 and 5.0–5.8. Each observation records an owner and method from the linked edition of Epic documentation. Historical declarations and overloads are left unspecified. |
| `udk_guide` | The UDK Canvas guide documents two UnrealScript methods. The guide does not establish a native declaration. |

Use `--coverage` to see every release series in the inventory, including
gaps. `observed` means at least one matching name has a reference for that
series. `unverified` means this collection lacks evidence. It cannot tell
whether an API was absent. Public API coverage is partial, especially for
UE3 and UE4 before 4.27. No ABI, implementation, address or native match is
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

[symbols.json](symbols.json) records pinned official UE 5.9 declarations for
`UObject::ProcessEvent` and the world-to-screen APIs exposed by
`UGameplayStatics`, `APlayerController` and `FSceneView`. File inspection can
report these declarations when a PE export or import table contains the
corresponding MSVC class/name prefix. In official sample game modules these
records commonly appear as imports from engine DLLs; that proves a reference,
not ownership of the implementation. These records cannot establish an
executable ABI, identify functions in stripped binaries or authorize automatic
names. No PAT files, machine-code patterns, engine source or sample binaries
are bundled. NeverD CLI and GUI integration remains separate.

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
