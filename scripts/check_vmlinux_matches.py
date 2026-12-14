#!/usr/bin/env python3
"""Compare NeverD sigs JSON to independent text symbols for the paired kernel."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess

from build_vmlinux import load


def candidate_aliases(row):
    aliases = row.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise ValueError("expected a list of candidate aliases")
    return aliases


def score(symbols, matches, base, *, functions=None, accepted=None):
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
            length = int(fields[1], 16)
            # nm also prints assembly labels. Only a defined executable STT_FUNC
            # of this exact extent is independent support for a function name.
            if length and (functions is None or name in functions.get((address, length), ())):
                sizes.add((address, name, length))

    exact, sized, rejected, wrong = set(), set(), set(), set()
    admitted = {}
    supplements = {}
    longer_helpers = []
    unknown = different = different_size = invalid_aliases = 0
    for row in matches:
        address = int(row["addr"], 16)
        name, length = row["name"], row["func_len"]
        aliases = candidate_aliases(row)
        if not names[address]:
            unknown += 1
            rejected.add(address)
        elif name not in names[address]:
            different += 1
            rejected.add(address)
        else:
            exact.add(address)
            if (address, name, length) in sizes:
                sized.add(address)
                if row.get("library", "").startswith("vmlinux-"):
                    supplements[address, name] = length
            else:
                different_size += 1
                rejected.add(address)
                if row.get("library") == "rbtree":
                    longer_helpers.append((address, name, length))
        if any((address, a, length) not in sizes for a in aliases):
            invalid_aliases += 1
            rejected.add(address)
        auto = row["auto_name"]
        if auto:
            if (admitted.setdefault(address, auto) != auto or
                    row.get("name_evidence") != "image_symbol" or
                    (auto != name and auto not in aliases) or (address, auto, length) not in sizes):
                wrong.add(address)
                rejected.add(address)
    # Diagnose old padded intervals but never whitelist them. One bad claim
    # disqualifies the entire address, independent of duplicate order.
    padded = sum(supplements.get((addr, name), length) < length
                 for addr, name, length in longer_helpers)
    if accepted is not None:
        accepted.extend(row for row in matches if int(row["addr"], 16) not in rejected)
    return {"rows": len(matches), "addresses": len(addresses), "exact_name": len(exact),
            "exact_name_and_size": len(sized), "different_name_rows": different,
            "different_size_rows": different_size, "unknown_rows": unknown,
            "invalid_alias_rows": invalid_aliases, "verified_addresses": len(addresses - rejected),
            "padded_helper_rows": padded, "auto": len(admitted), "wrong_auto": len(wrong)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vmlinux", type=Path)
    parser.add_argument("image", type=Path, help="raw arm64 Image or linked ELF, not a bzImage")
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("matches", type=Path, nargs="?", help="existing neverd sigs --json file")
    inputs.add_argument("--run", type=Path, metavar="NEVERD", help="run the CLI on this image")
    parser.add_argument("--sig-base", type=Path, help="signature root for --run (default: this repo)")
    parser.add_argument("--verified-json", type=Path, help="new file for verified rows from --run")
    args = parser.parse_args()
    if not args.run and (args.verified_json or args.sig_base):
        parser.error("--verified-json and --sig-base require --run")
    source = load("reference", args.vmlinux, args.image)
    with args.image.open("rb") as stream:
        raw = stream.read(4) != b"\x7fELF"
    # NeverD reports raw file offsets for Image, linked addresses for ELF.
    base = next(s.address for s in source.sections.values() if s.name == ".head.text") if raw else 0
    functions = {(source.sections[index].address + offset - base, size): names
                 for (index, offset, size), names in source.functions.items()}
    if args.run:
        root = args.sig_base or Path(__file__).resolve().parents[1]
        matches = json.loads(subprocess.check_output(
            [args.run, "sigs", args.image.resolve(), "--auto", "--sig-base", root, "--json"]))
    else:
        matches = json.loads(args.matches.read_bytes())
    accepted = [] if args.verified_json else None
    cmd = ["llvm-nm", "--defined-only", "--no-sort", "-S", str(args.vmlinux.resolve())]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        result = score(proc.stdout, matches, base, functions=functions, accepted=accepted)
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, cmd)
    if args.verified_json:
        with args.verified_json.open("x", encoding="utf-8") as out:
            json.dump(accepted, out, separators=(",", ":"))
            out.write("\n")
    print(json.dumps({"build_id": source.metadata["build_id"],
                      "image_sha256": source.metadata["image_sha256"], **result}, indent=2))
    if not result["addresses"] or result["verified_addresses"] != result["addresses"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
