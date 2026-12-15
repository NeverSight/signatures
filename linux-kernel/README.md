# Linux kernel signatures

This tree is separate from user-space ELF and Windows PE libraries. It
covers arm64 (including Android GKI), x86-64 and i386. NeverD uses two
independent kinds of evidence (types and code patterns):

* [LinuxKernel.h](LinuxKernel.h) supplies the common Local Types fallback
  previously carried in [NeverD](https://github.com/NeverSight/NeverD/blob/5602729d34/lib/types/headers/LinuxKernel.h).
  Compile it for the target, not the host. Native BTF / debug information
  takes priority. Do not guess a task, memory manager, register frame or
  lock layout from a version string. Compressed x86 boot images can use
  the header but require unpacking for code signatures.
* The `rbtree.pat` files cover linked variants of six traversal helpers
  from [Linux lib/rbtree.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/lib/rbtree.c).
  Literal bytes cover the entire linked extent. The stripped Debian
  intervals have also been checked against ELF sizes. Alignment before
  the next symbol is not part of the match. These are
  candidates, not proof of a name, source version or prototype. There are
  no wildcard relocations or build-specific address rules.
* The `vmlinux-*.pat` files supplement those helpers with linked functions
  from 45 arm64, six x86-64 and four i386 kernels. They cover
  executable sections, including init and exit code. The files for one
  target form **one set**. Identical bodies shared across builds are
  stored under the first source label in sorted order, not repeated in
  every file. A file name is not a version test.

## Kernel matrix

The [paired-image results](../reports/linux-kernel.md) distinguish exact
candidate names from entries that NeverD may name automatically. The
[public input list](../validation/linux-kernel/sources.json) identifies
26 Android CI builds and 16 Debian package pairs. The other 13 source
ELFs are local builds identified by hash in the arm64 manifest. They are
not prerequisites for using the published patterns. Regenerating with
only public inputs is a **different corpus**: per-target name agreement,
uniqueness checks and deduplication depend on the entire input set.

| Public kernel family | Variants |
| --- | --- |
| Android 12 / 5.10 | 5.10.198, .205, .209, .218, .226 and .237, 4 KiB |
| Android 13 / 5.10 | 5.10.209, .223, .234, .238 and .269, 4 KiB |
| Android 13 / 5.15 | 5.15.211 and 5.15.223, 4 KiB |
| Android 14 / 5.15 | 5.15.208 and 5.15.216, 4 KiB |
| Android 14 / 6.1 | 6.1.176 and 6.1.182, 4 KiB |
| Android 15 / 6.6, 16 / 6.12, 17 / 6.18 | 4 KiB and two 16 KiB builds per branch |
| Debian arm64 and amd64 | 4.19, 5.10, 6.1, 6.12, 7.3 and a 6.1 cloud build |
| Debian i386 (686-pae) | 4.19, 5.10 and two 6.1 builds |

Use the [Android release index](https://source.android.com/docs/core/architecture/kernel/gki-release-builds)
to identify the branch. The Android platform release matters: the 5.10
and 5.15 branches each have two distinct KMI lines. Download both public
artifacts from the same build and target. A source kit, an export list or
a matching module ABI CRC does not supply a linked function body.

For Debian, verify the package SHA-256 from the public input list before
extracting the indicated regular member. Use the uncompressed arm64
Image or the linked ELF payload inside x86 bzImage, not its compressed
wrapper. For 7.3 the regular debug member is under the release's modules
directory, not the symlink under boot. The manifests hash the **unpacked**
files. Public mirrors can rotate packages; if a package disappears, use
[Debian Snapshot](https://snapshot.debian.org/) and check its digest.

## Full vmlinux extraction

The extractor reads every defined `STT_FUNC` in allocated executable
`SHT_PROGBITS` sections of the linked ELF. It groups aliases only at the
same section, address and size. It does not use the next symbol to invent
a size. Each build gets a compressed TSV with the section, virtual address,
decimal length, SHA-256 of the complete extent, disposition and original
names. A zero size gets no digest. Keep the audit directory outside the
runtime tree.

Each target's `vmlinux.sources.json` records the input hashes, GNU build
IDs, executable-section hashes, counts by disposition and hash of each
output pack. In addition to `emitted`, `shared` and `existing` (already
in the rbtree pack), the inventory can contain:

- `zero_size`, `unaligned` (arm64, including one-byte CFI type identifiers)
  and `short` (below NeverD's 16-byte evidence floor).
- `cfi_table`: within the linker-declared CFI jump table. A stub's ELF size
  can extend over many neighbouring entries; these are not ordinary bodies.
- `name_conflict`: occurrences of the same bytes do not share any exact
  linkage name. Only names common to **all** occurrences are emitted.
- `collision`: a literal match occurs outside a complete valid source
  extent or fails a check map. The test covers every byte offset within
  each executable section, including non-entry positions and prefixes
  of longer bodies.

Each kernel pattern states up to 32 leading bytes and **all remaining
bytes** as a literal tail. The PAT checksum window is empty (`00 0000`),
for both short and long functions. A matching prefix, length, CRC and
tail can still conceal different instructions inside the checksum window.
The generator uses CRC only to narrow the search and count how many
supplement patterns a compact encoding would have put at risk
(`crc_collisions`), never as a substitute for matching the bytes.
Branch displacements and addresses
are not wildcarded. A changed link or configuration can invalidate
a pattern even when source names agree. Conversely, another build can reuse
an identical body for a different function. NeverD treats these as byte
candidates, not proof of a name or ABI. Compare distinct candidate addresses
against independent symbols, not the number of lines in the database.

Run from the repository root with Python 3.10+ and pyelftools. Supply
every build for one architecture in the same invocation. Use each manifest
key as its build label. The third argument is the paired arm64 Image or
linked ELF; the executable sections must agree byte for byte. If the
source carries a GNU build ID, that ID must also match. A raw Image must
contain the same note at the linked position. For instance, signing an
EFI header can change `.head.text`; use the corresponding unsigned image,
not a mask for the changed bytes. Use `-` only for an unpaired input.
The generator reads the release from `linux_banner` and the arm64 page
size from the [boot header](https://docs.kernel.org/arch/arm64/booting.html)
when available. It does not infer them from a file name. Use a fresh
output directory and replace the complete target supplement, never
append to a previous run.

```sh
python3 -B scripts/build_vmlinux.py --output /tmp/new/linux-kernel --audit /tmp/audit \
  --source build-a /path/to/a/vmlinux /path/to/a/Image \
  --source build-b /path/to/b/vmlinux -
python3 -B scripts/tests/test_vmlinux.py -v
neverd sigs /path/to/other/Image --auto --sig-base /tmp/new --json
```

The scratch target contains only supplements. To test the combined tree,
also copy its matching `rbtree.pat` to the target directory or use
`--sig-base` with the root of this repository. NeverD compares discovered
entries, not all offsets. Do not interpret a same-build round trip as
cross-build coverage.

### Using raw Images as negative evidence

For arm64, repeat `--check-map IMAGE TEXT_OFFSETS` for independent Images
without a paired ELF. Each UTF-8 line is a hexadecimal **file offset**
(no `0x` prefix), a text kind (`T`, `t`, `W` or `w`) and one exact symbol
name, separated by whitespace. Include every text label and alias, with
`_text` at zero. Convert linked addresses using the actual image origin,
not the first listed address of a partial map. Example:

```text
0 T _text
10000 T _stext
10000 t first_handler
```

Each occurrence must support **all** proposed names at that offset. A
missing entry, conflicting spelling or unsupported alias excludes that
body from the entire arm64 supplement. A CRC-only collision is not a
literal occurrence. The map never contributes names or function
lengths. Use independently verified complete maps: a shifted or incomplete
one can remove good candidates. The five published check receipts record
image and map hashes and veto occurrences, not private symbol tables.
Counts can overlap across checks and with other exclusions. These Images
are controls used to build the pack, **not** holdout measurements.

## Checking the actual matcher

From the repository root, using a paired build and LLVM's `llvm-nm`, run
the matcher and write a new file of strictly verified rows:

```sh
python3 -B scripts/check_vmlinux_matches.py /path/to/vmlinux /path/to/Image \
  --run /path/to/neverd --sig-base "$PWD" --verified-json /tmp/new-verified.json
```

The checker compares **each** name and alias with both the executable
ELF function extent and the independent text-symbol listing. An automatic
name must be one of the candidate spellings at the same size, have
`image_symbol` evidence, and agree with other automatic names there.
One bad row excludes the whole address, including otherwise valid
duplicates. A padded legacy helper still fails if another row has the
right size. The output retains original rows only; it never promotes a
candidate to an automatic name or changes the installed matcher.

Exit status is nonzero for no results or any rejected address, even when
the command wrote a partial verified subset. Inspect `verified_addresses`,
not only `exact_name`. The output path must not already exist. For a
diagnostic comparison with saved output, use:

```sh
neverd sigs /path/to/Image --auto --sig-base "$PWD" --json > /tmp/matches.json
python3 -B scripts/check_vmlinux_matches.py /path/to/vmlinux /path/to/Image /tmp/matches.json
```

Use the same linked ELF in place of Image in both commands for x86.
Saved JSON has no input digest, so it cannot be used to export a verified
subset. The [holdout pairs](../validation/linux-kernel/holdouts.json) are
not used in extraction or vetoes. Matching a name and an extent still
does not establish the prototype.

## Private patterns for a mapped arm64 Image

If a raw Image has an independently recovered **complete** text map
but no matching ELF, the public packs are not the only option. Build
a local subset from one or more unstripped arm64 kernels. Their release
strings do not need to match. Exact spellings are required. By default
the entire donor body must be byte-identical at the named offset.

Use the [file-offset format](#using-raw-images-as-negative-evidence)
above, including aliases. The target Image and its map must be from
the same build. Do not derive names from signature results or substitute
an export list. Give the tool a **new private directory**, outside
the repository and any automatic signature search path:

```sh
python3 -B scripts/build_mapped_kernel.py /path/to/Image /path/to/text.map \
  --source /path/to/a/vmlinux --source /path/to/b/vmlinux \
  --run /path/to/neverd --output /tmp/local-kernel-check
```

The tool checks a donor's entire ELF function body at an independently
named target offset. It never estimates a size from the next label.
Competing donor sizes, a label inside the proposed interval or a copy at
an unsupported position veto the pattern. Only spelling(s) supported at
**every** occurrence survive.

Optionally repeat the command with a new output path and
`--verify-branches`. This adds a separate check for arm64 functions
whose only differences are immediate displacements of direct B or BL
instructions. It does **not** change the default, rescue a rejected
exact match or allow wildcards in the PAT.

- The caller and each external destination must have a unique spelling
  and start in both inputs, with an eligible donor ELF function wholly
  inside mapped code (`$x`, not `$d`). Missing mapping evidence is not code.
- Every external B/BL, even an unchanged one, must land at the corresponding
  named entry. Opcodes must match. Internal branches and all other bytes
  stay identical, with at least 16 unchanged bytes outside the changed words.
- A single supported donor length must end exactly at a real next text
  label. The target body must occur only once in the whole Image, including
  unaligned positions. The PAT contains **all literal target bytes**.

The following additional checks are independently opt-in and require
`--verify-branches`. Use a new private directory for each comparison.

- `--verify-callee-aliases` also permits a direct **destination** with
  several names for a single nonzero donor function extent. Require every
  function spelling at just one start on each side, the same complete
  literal callee body without an interior target label, and no unexplained
  labels. A co-located zero-size donor marker may account for an extra map
  label, but never supplies an extent or an emitted name. This does not
  admit aliased callers or create a PAT for the destination.
- `--alternatives START END` also permits a gap between the donor-sized
  caller and the next real label **only** for matching arm64 alternative
  storage. Supply the full, independently known `__alt_instructions` and
  `__alt_instructions_end` as hex **file offsets** in this Image (exclusive
  end), not VAs, a guessed span or offsets from another build. Omit this
  option if either bound is missing. The donor must have a mapped
  `.altinstructions` section. Its records and the Image records must agree
  on the relative patch sites, storage, feature IDs and sizes. The patch
  sites must be unchanged inside the function. Replacement bytes must
  match and tile the entire gap. No callbacks, overlaps or padding.
  Storage never contributes to PAT length.
- `--reference-map DATA_VAS` checks address changes in addition to B/BL.
  Use an independent, complete data map for this **exact** raw Image.
  The first row is the page-aligned linked VA of `_text` followed by
  `T _text`. Then include every in-file `R/r/D/d/V/v` label, including
  aliases and interior labels, once per (address, spelling). Use three
  whitespace-separated fields: **linked hex VA without 0x**, kind and
  exact name. Unlike the text map these are not file offsets: objects
  can contain absolute addresses. A unique `linux_banner` must point to
  the Image banner. This checks coordinates, not map completeness.

### What the reference check accepts

Only the immediate fields of ADRP and a consuming 64-bit ADD (unshifted)
or unsigned-offset integer load may differ. The same non-SP register
must be the page destination, base and overwritten destination. Require
adjacency or one independent NOP, MOVZ, ADRP or self-consuming ADD/load;
reject a direct branch into the sequence after ADRP. Resolve both pages
at the actual instruction PCs, including negative displacements and load
scaling. Even when only one word changed, prove the pair as a unit.

- Data references must agree on one unambiguous, file-backed ELF
  `STT_OBJECT`, size and field displacement. Both next data labels must
  coincide with the donor-sized end. In this mode, exclude all-zero objects,
  even as address destinations: alignment padding can hide a different size.
  The entire object must match literally or be
  entirely zeroes and aligned 64-bit addresses with identical nonzero
  positions and independently matching named destinations. Every such
  address must be a data start of the same size or a verified jump slot.
  No arbitrary changed fields, anonymous strings or name normalization.
- ADD may address a unique eight-byte slot inside both CFI tables. Require
  matching names, a mapped donor slot, a real next label and BTI c; B
  to the same unique eligible named destination. This proves an address:
  it never treats a jump-table symbol's reported length as a function.

Two additional switches require both `--reference-map` and
`--verify-branches`. Neither is implicit:

- `--export-versions /path/to/Module.symvers` checks an **address**, not
  the size of a zero-filled target object. Supply five tab-separated
  columns per row: nonzero eight-digit hex CRC with `0x`, unique symbol,
  `vmlinux`, `EXPORT_SYMBOL` or `EXPORT_SYMBOL_GPL`, and namespace
  (keep the final tab if empty). Both files must have the matching
  PREL32 export triple, name and namespace strings, and absolute CRC at
  the corresponding ordinal in that class. Require a unique aligned
  eight-byte donor object, a zero-filled interval on both sides and the
  same unique next label at +8. Each address pair needs at least two
  separately proved 64-bit loads from its exact start in the same caller.
  Only for those loads, an unchanged independent 64-bit SP/FP-relative
  load without writeback may separate the pair. A matching CRC alone
  cannot establish identity. Zero-filled intervals still cannot supply
  general object or pointer evidence.
- `--verify-cfi-markers` allows a single additional donor symbol on a
  direct slot ADD: a local hidden one-byte ELF function symbol named
  `__typeid__ZTSF…E_global_addr`. The slot must be named exactly
  `<callee>.cfi_jt` on both sides. All other slot checks still apply.
  Never treat the marker as an alias, a callee, a pointer-chain witness
  or an independent function.

All checks for a caller use the same donor. Keep the original branch-only
witness when available. No instruction bytes are masked in the resulting
PAT. No option lifts the competing-size, alias or whole-Image copy veto.

### Private outputs

The tool replays the literal PAT with `neverd sigs --sig-file` and checks
each result, alias and automatic name before writing:

- `receipt.json`: input and output SHA-256 digests and counts. A pattern
  may have multiple sites and the CLI may not discover every site.
  With the option, `branch_check` counts the additional sites, returned
  addresses and automatic names as subsets of the totals. Additional
  switches are recorded as `verify_callee_aliases` and `alternatives`
  (integer offsets), only when requested. The reference option records
  `reference_map_sha256` and `reference_check` (a subset of `branch_check`,
  not extra matches). The two linkage switches record
  `export_versions_sha256` and/or `verify_cfi_markers` plus `linkage_check`:
  distinct sites and counts of export loads and marked slots. Multiple
  references can contribute to the same site.
- `sites.jsonl`: one record per corroborated site, including file offset,
  donor length, body digest, a source digest for each spelling and the
  result of replay. Only additional sites have `branch_proof`: donor start
  and body hash, changed-word count and every external B/BL (byte offset
  in the body, callee, donor VA and target file offset). For alias groups,
  `callee` is just the first sorted name; check `callee_aliases`, size and
  digest as well. A proved tail carries `alternatives` with its end, byte
  digest and records [patch offset, storage offset, feature, size] relative
  to the caller start. A reference proof adds `references` (page and low
  byte positions, resolved VA and Image offset, object or slot evidence)
  and `changes` (byte position and original word for every difference).
  An export records its name, version, class, namespace and following
  name. A marked slot also records `donor_marker`.
  In that mode `changed_words` also includes non-branch changes.
- `kernel-<image-sha256>.pat`: for this **exact Image only**. Check the
  Image and PAT digests against the receipt before loading it explicitly.
  The PAT format itself does not enforce image identity.

Only the donor length is known. This is not independent confirmation of
the target function's end, a prototype or cross-build accuracy. A private
pattern is never added to the general library. Never publish the output
directory or put it under `linux-kernel/`.

Run `python3 -B scripts/tests/test_mapped_kernel.py -v` for coverage of
conflicting lengths, interior labels, shared spellings and failed replays.
Run `python3 -B scripts/tests/test_mapped_branches.py -v` for the optional
checks, including changed opcodes, incorrect destinations and literal pools.
Run `python3 -B scripts/tests/test_mapped_references.py -v` for pair,
object, address-record and jump-slot checks. Run
`python3 -B scripts/tests/test_mapped_linkage.py -v` for export and
hidden-marker checks.

## Reproducing the six rbtree helpers

See each `rbtree.sources.json` for build labels, SHA-256 of the scanned
bytes (ELF .text or the complete raw Image), retained patterns, omitted
names and validation-only inputs. Sources are Android arm64 GKI builds
from 5.10 to 6.18 and Debian arm64, amd64 and i386 kernels. The additional
arm64 checks include a 4.9 CFI build and a 7.x build with Rust wrappers.
An identical body under a different name, or a match inside a longer
function, disqualifies the pattern in the whole target pack.

Run from the repository root with Python 3.10+, pyelftools and llvm-nm.
Pass all source and check builds for a target in a single invocation.
For a stripped ELF, supply a matching System.map (hex VA, symbol kind,
name). For a raw Image, supply **file offsets**, not linked VAs; use
`offset size T name` with hex sizes or include all consecutive text symbols
so the next start bounds each interval. A dash selects llvm-nm -S for
an unstripped vmlinux. For each donor ELF not already
present as a sized ELF source or check, including the debug vmlinux for
each stripped input, pass `--check sized-<manifest-label> /path/to/vmlinux -`.
This catches both intervals extending past actual function ends and
functions reused under other names (e.g. Rust wrappers). Regenerate the
helper pack before the full supplement, which deduplicates against it.
The publication tests require `verified_rbtree_patterns` to cover the
entire helper pack: no old pattern may bypass the joint collision checks.
Use a scratch output directory when testing a subset.

```sh
python3 scripts/build_linux_kernel.py --output /tmp/kernel-packs \
  --source gki vmlinux - --source debian Image offsets.map \
  --check validation other.vmlinux -
python3 -B scripts/tests/test_linux_kernel.py -v
```

The tests check pack provenance, collision handling and the target layouts
of the fallback declarations with Clang. For integration, load both kernel
and user-space fixtures with NeverD and compare **candidate** addresses
against independent symbol tables before updating the submodule pin.
