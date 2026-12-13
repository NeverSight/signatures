# Linux kernel signatures

This tree is separate from user-space ELF and Windows PE libraries. It
covers arm64 (including Android GKI), x86-64 and i386. NeverD uses two
independent kinds of evidence:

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

## Reproduction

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
