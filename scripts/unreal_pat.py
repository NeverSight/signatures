#!/usr/bin/env python3
"""Build Unreal API PAT signatures from authorized object-file build output.

The input is a trusted Unreal build intermediates directory for one target,
platform and configuration. Final linked DLLs are not accepted here: they do
not preserve the object relocation facts that NeverD needs in order to place
machine-code wildcards soundly.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

import coff_symbols
import unreal_db

INPUT_SUFFIXES = {".obj", ".lib", ".o", ".a"}
FULL_COVERAGE_TAIL = 65535
PUBLIC_NAME = re.compile(r":0000\Z")


def itanium_prefix(row):
    for key in ("class", "name"):
        value = row[key]
        if not value or any(not (char.isascii() and (char.isalnum() or char == "_"))
                            for char in value):
            raise ValueError(f"cannot derive an Itanium prefix for {row['id']}")
    owner, name = row["class"], row["name"]
    tail = re.sub(r"\s+(?:override|final)\s*$", "", row["declaration"].rstrip())
    tail = re.sub(r"\s+noexcept(?:\s*\([^)]*\))?\s*$", "", tail)
    const = "K" if re.search(r"\sconst$", tail) else ""
    expected = f"_ZN{const}{len(owner)}{owner}{len(name)}{name}"
    if row["itanium_prefix"] != expected:
        raise ValueError(f"invalid Itanium prefix for {row['id']}")
    return expected


def object_prefixes(row):
    itanium = itanium_prefix(row)
    return (row["msvc_export_prefix"], itanium, "_" + itanium)


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def input_files(root):
    files = []
    for path in sorted(root.rglob("*")):
        if (path.is_file() and not path.is_symlink()
                and path.suffix.casefold() in INPUT_SUFFIXES):
            files.append(path)
    return files


def scan(root):
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"not an object build directory: {root}")
    rows = unreal_db.load("symbols.json")["functions"]
    files = input_files(root)
    if not files:
        raise ValueError("no object files or machine-code archives below the selected directory")
    inputs = []
    symbols = []
    for row in rows:
        symbols.append({"id": row["id"], "qualified_name": row["qualified_name"],
                        "msvc_export_prefix": row["msvc_export_prefix"],
                        "itanium_prefix": itanium_prefix(row),
                        "definitions": []})
    by_prefix = {}
    for index, row in enumerate(rows):
        for prefix in object_prefixes(row):
            if prefix in by_prefix:
                raise ValueError(f"duplicate Unreal object symbol prefix: {prefix}")
            by_prefix[prefix] = index
    for path in files:
        try:
            names = coff_symbols.code_symbols(path)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        matched = {}
        for prefix, index in by_prefix.items():
            found = sorted(name for name in names if name.startswith(prefix))
            if found:
                matched[prefix] = found
        if not matched:
            continue
        relative = path.relative_to(root).as_posix()
        record = {"path": relative, "size": path.stat().st_size,
                  "sha256": sha256(path), "symbols": {}}
        for prefix, found in sorted(matched.items()):
            index = by_prefix[prefix]
            row = rows[index]
            record["symbols"][row["id"]] = found
            symbols[index]["definitions"].append({"input": relative, "names": found})
        inputs.append(record)
    for row in symbols:
        row["status"] = "definitions_present" if row["definitions"] else "missing"
    return {"format_version": 1, "kind": "unreal_object_scan",
            "root": str(root), "candidate_files": len(files),
            "inputs": inputs, "symbols": symbols}


def scan_inputs(result, root):
    return [root / row["path"] for row in result["inputs"]]


def public_names(line):
    fields = line.split()
    return [fields[index + 1] for index, field in enumerate(fields[:-1])
            if PUBLIC_NAME.fullmatch(field)]


def coverage(lines, symbols):
    covered = {row["id"]: set() for row in symbols}
    for line in lines:
        for name in public_names(line):
            for row in symbols:
                if any(name.startswith(prefix) for prefix in object_prefixes(row)):
                    covered[row["id"]].add(name)
    return covered


def catalog_lines(lines, symbols):
    return [line for line in lines
            if any(name.startswith(prefix)
                   for name in public_names(line) for row in symbols
                   for prefix in object_prefixes(row))]


def run_sigmaker(sigmaker, inputs, machine, tail, output):
    command = [str(sigmaker), "sigmaker", *map(str, inputs),
               "-o", str(output), "--machine", machine,
               "--tail", str(tail), "--references"]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f"neverd sigmaker failed ({result.returncode}): {detail}")
    return result.stdout.strip()


def verify(sigmaker, output):
    result = subprocess.run([str(sigmaker), "sigmaker", "--verify", str(output)],
                            capture_output=True, text=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f"generated PAT does not verify: {detail}")


def load_settler(sigmaker, neverd_source=None):
    """Load NeverD's tested PAT collision settler beside a source checkout."""

    script = None
    if neverd_source is not None:
        script = neverd_source.resolve() / "scripts/signatures/build_msvc_signatures.py"
        if not script.is_file():
            raise ValueError(f"NeverD signature builder not found: {script}")
    else:
        for parent in sigmaker.resolve().parents:
            candidate = parent / "scripts/signatures/build_msvc_signatures.py"
            if candidate.is_file():
                script = candidate
                break
    if script is None:
        raise ValueError("collision settling requires NeverD's "
                         "scripts/signatures/build_msvc_signatures.py; pass --neverd-source")
    spec = importlib.util.spec_from_file_location("neverd_unreal_pat_settler", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module, script


def settle_lines(lines, builder):
    try:
        folded = builder.fold(lines)
        builder.settle_directory({Path("unreal-api.pat"): folded})
    except builder.BuildError as exc:
        raise ValueError(f"generated PAT collision settling failed: {exc}") from exc
    stats = {"duplicates": folded.duplicates,
             "merged_aliases": folded.merged_aliases,
             "conflicting_groups": folded.conflicting_groups,
             "conflicting_lines": folded.conflicting_lines,
             "distinguished_lines": folded.distinguished_lines,
             "dropped_across_files": folded.dropped_across_files,
             "dropped_covered": folded.dropped_covered}
    return folded.texts, stats


def generate(root, sigmaker, output, machine, tail, catalog_only, require_all,
             neverd_source=None):
    root = root.resolve()
    sigmaker = sigmaker.resolve()
    output = output.resolve()
    if not sigmaker.is_file():
        raise ValueError(f"not a neverd executable: {sigmaker}")
    if not output.parent.is_dir():
        raise ValueError(f"output directory does not exist: {output.parent}")
    result = scan(root)
    inputs = scan_inputs(result, root)
    if not inputs:
        raise ValueError("no cataloged Unreal API definitions found in object input")
    rows = unreal_db.load("symbols.json")["functions"]
    builder, builder_script = load_settler(sigmaker, neverd_source)
    summary = run_sigmaker(sigmaker, inputs, machine, tail, output)
    summary = summary.replace(str(output), output.name)
    generated_lines = [line.rstrip("\n")
                       for line in output.read_text(encoding="utf-8").splitlines()
                       if line.strip()]
    lines, settlement = settle_lines(generated_lines, builder)
    if catalog_only:
        lines = catalog_lines(lines, rows)
        if not lines:
            raise ValueError("sigmaker wrote no lines for cataloged Unreal API symbols")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verify(sigmaker, output)
    found = coverage(lines, rows)
    covered = sorted(row["id"] for row in rows if found[row["id"]])
    missing = sorted(row["id"] for row in rows if not found[row["id"]])
    if require_all and missing:
        raise ValueError("cataloged Unreal API symbols missing PAT coverage: " + ", ".join(missing))
    record = {"format_version": 1, "kind": "unreal_api_pat_sources",
              "machine": machine, "tail": tail, "catalog_only": catalog_only,
              "sigmaker_sha256": sha256(sigmaker),
              "collision_settler": "neverd/scripts/signatures/build_msvc_signatures.py",
              "collision_settler_sha256": sha256(builder_script),
              "sigmaker_summary": summary, "generated_lines": len(generated_lines),
              "settlement": settlement, "output_lines": len(lines),
              "inputs": result["inputs"], "scan_symbols": result["symbols"],
              "covered_symbols": covered, "missing_symbols": missing,
              "covered_names": {key: sorted(value) for key, value in sorted(found.items()) if value}}
    manifest = output.with_suffix(".sources.json")
    manifest.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return {"status": "generated", "output": str(output),
            "manifest": str(manifest), "inputs": len(inputs),
            "lines": len(lines), "covered": len(covered),
            "missing_symbols": missing}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    scan_cmd = modes.add_parser("scan", help="inventory matching object definitions")
    scan_cmd.add_argument("root", type=Path)
    gen = modes.add_parser("generate", help="build and verify a PAT file")
    gen.add_argument("root", type=Path)
    gen.add_argument("--sigmaker", type=Path, required=True,
                     help="trusted neverd executable; its sigmaker subcommand is used")
    gen.add_argument("--output", type=Path, required=True)
    gen.add_argument("--machine", default="x64")
    gen.add_argument("--tail", type=int, default=FULL_COVERAGE_TAIL)
    gen.add_argument("--catalog-only", action="store_true",
                     help="keep only lines whose public names are in the Unreal API catalog")
    gen.add_argument("--require-all", action="store_true",
                     help="fail unless every cataloged API has at least one emitted public name")
    gen.add_argument("--neverd-source", type=Path,
                     help="NeverD source checkout containing scripts/signatures/build_msvc_signatures.py")
    args = parser.parse_args()
    if args.mode == "scan":
        result = scan(args.root)
    else:
        result = generate(args.root, args.sigmaker, args.output, args.machine,
                          args.tail, args.catalog_only, args.require_all,
                          args.neverd_source)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc))
