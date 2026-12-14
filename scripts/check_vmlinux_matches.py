#!/usr/bin/env python3
"""Compare NeverD sigs JSON to independent text symbols for the paired kernel."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess

from build_vmlinux import load


def score(symbols, matches, base):
    addresses = {int(row["addr"], 16) for row in matches}
    names = defaultdict(set)
    sizes = set()
    for line in symbols:
        fields = line.split(maxsplit=3)
        if len(fields) != 4 or fields[2] not in ("t", "T", "w", "W"):
            continue
        address = int(fields[0], 16) - base
        if address in addresses:
            name = fields[3].rstrip("\r\n")
            names[address].add(name)
            sizes.add((address, name, int(fields[1], 16)))

    exact, sized, admitted, wrong = set(), set(), set(), set()
    supplements = {}
    longer_helpers = []
    unknown = different = different_size = 0
    for row in matches:
        address = int(row["addr"], 16)
        name = row["name"]
        if not names[address]:
            unknown += 1
        elif name not in names[address]:
            different += 1
        else:
            exact.add(address)
            if (address, name, row["func_len"]) in sizes:
                sized.add(address)
                if row.get("library", "").startswith("vmlinux-"):
                    supplements[address, name] = row["func_len"]
            elif row.get("library") == "rbtree":
                longer_helpers.append((address, name, row["func_len"]))
            else:
                different_size += 1
        if row["auto_name"]:
            admitted.add(address)
            if row["auto_name"] not in names[address]:
                wrong.add(address)
    # The stripped-image helper pack sometimes extends to the next text symbol.
    # Do not count it as a size match, or excuse it without an exact ELF row.
    padded = sum(supplements.get((addr, name), length) < length
                 for addr, name, length in longer_helpers)
    different_size += len(longer_helpers) - padded
    return {"rows": len(matches), "addresses": len(addresses), "exact_name": len(exact),
            "exact_name_and_size": len(sized), "different_name_rows": different,
            "different_size_rows": different_size, "unknown_rows": unknown,
            "padded_helper_rows": padded, "auto": len(admitted), "wrong_auto": len(wrong)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vmlinux", type=Path)
    parser.add_argument("image", type=Path, help="raw arm64 Image or linked ELF, not a bzImage")
    parser.add_argument("matches", type=Path, help="neverd sigs --json output for that image")
    args = parser.parse_args()
    source = load("reference", args.vmlinux, args.image)
    with args.image.open("rb") as stream:
        raw = stream.read(4) != b"\x7fELF"
    # NeverD reports raw file offsets for Image, linked addresses for ELF.
    base = next(s.address for s in source.sections.values() if s.name == ".head.text") if raw else 0
    matches = json.loads(args.matches.read_bytes())
    cmd = ["llvm-nm", "--defined-only", "--no-sort", "-S", str(args.vmlinux.resolve())]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        result = score(proc.stdout, matches, base)
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, cmd)
    print(json.dumps({"build_id": source.metadata["build_id"], **result}, indent=2))
    if (not result["addresses"] or result["different_name_rows"] or
            result["different_size_rows"] or result["unknown_rows"] or result["wrong_auto"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
