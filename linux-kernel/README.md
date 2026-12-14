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
  The 32-byte prefix and CRC cover the linked extent, including any
  alignment before the next text symbol for a stripped build. These are
  candidates, not proof of a name, source version or prototype. There are
  no wildcard relocations or build-specific address rules.
* The `vmlinux-*.pat` files supplement those helpers with linked functions
  from 30 arm64, five x86-64 and three i386 kernels. They cover
  executable sections, including init and exit code. The files for one
  target form **one set**. Identical bodies shared across builds are
  stored under the first source label in sorted order, not repeated in
  every file. A file name is not a version test.

## Kernel matrix

The [paired-image results](../reports/linux-kernel.md) distinguish exact
candidate names from entries that NeverD may name automatically. The
[public input list](../validation/linux-kernel/sources.json) identifies
12 Android CI builds and 13 Debian package pairs. The other 13 source
ELFs are local builds identified by hash in the arm64 manifest. They are
not prerequisites for using the published patterns. Regenerating with
only public inputs is a **different corpus**: per-target name agreement,
uniqueness checks and deduplication depend on the entire input set.

| Public kernel family | Variants |
| --- | --- |
| Android 12 / 5.10 | 5.10.198 and 5.10.209, 4 KiB |
| Android 13 / 5.10 | 5.10.269, 4 KiB |
| Android 13 and 14 / 5.15 | 5.15.223 and 5.15.216, 4 KiB |
| Android 14 / 6.1 | 6.1.182, 4 KiB |
| Android 15 / 6.6, 16 / 6.12, 17 / 6.18 | 4 KiB **and** 16 KiB per branch |
| Debian arm64 and amd64 | 4.19, 5.10, 6.1, 6.12 and 7.3 |
| Debian i386 (686-pae) | 4.19, 5.10 and 6.1 |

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
- `collision`: even a literal match occurs outside a complete valid
  source extent. The test covers every byte offset within each input
  executable section, including non-entry positions and prefixes of
  longer bodies. A CRC match on **different** bytes instead forces the
  whole window to be stored literally (`crc_promotions` in the receipt).
  An identical off-entry occurrence still excludes that pattern.

A pattern states up to 32 leading bytes, a FLIRT CRC over up to 255 more
and **all remaining bytes** as a literal tail. If distinct source bodies
share their first 32 bytes and the CRC would cover the entire remainder,
the supplement instead states that remainder literally. Otherwise, for
example, hundreds of different routines could be distinguished only by
a 16-bit checksum of their remaining instructions. The collision audit
starts with the weaker compact form. Branch displacements and addresses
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

## Checking the actual matcher

From the repository root, using a paired build and LLVM's `llvm-nm`:

```sh
neverd sigs /path/to/Image --auto --sig-base "$PWD" --json > /tmp/matches.json
python3 -B scripts/check_vmlinux_matches.py /path/to/vmlinux /path/to/Image /tmp/matches.json
```

Use the same linked ELF in place of Image in both commands for x86.
The checker verifies the source/image pair, then compares addresses
against independently listed text symbols, keeping aliases. It counts
distinct addresses, names with a matching symbol size, and automatic
names separately. It reports a longer legacy rbtree interval separately
as `padded_helper_rows` only if a vmlinux pattern at the same address
matches both the same name and the exact ELF size. It exits nonzero for
an empty result, unknown address, different candidate name, any other
size discrepancy or incorrect automatic name. A name match
does not establish the function end or prototype. Always regenerate
the JSON for the image under test; it contains no input digest.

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
an unstripped vmlinux. Use a scratch output directory when testing a subset.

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
