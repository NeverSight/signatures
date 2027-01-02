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
DATA_NAME = re.compile(r"&[0-9A-F]{4}\Z")
LOCAL_DATA_NAME = re.compile(r"%[0-9A-F]{4}\Z")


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


def global_spellings(row):
    return tuple(row[key]
                 for key in ("msvc_symbol", "itanium_symbol", "macho_symbol")
                 if row.get(key))


def accessor_match(name, accessor):
    return name.startswith(accessor.get("msvc_prefix")
                           or "?" + accessor["name"] + "@@")


def internal_accessors(rows):
    accessors = []
    for row in rows:
        for key in ("accessors", "anchor_functions"):
            for accessor in row.get(key, []):
                accessors.append({"data_id": row["id"], "name": accessor["name"],
                                  "msvc_prefix": accessor.get("msvc_prefix"),
                                  "kind": key, "occurrences": []})
    return accessors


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
    catalog = unreal_db.load("symbols.json")
    rows = catalog["functions"]
    global_rows = catalog.get("globals", [])
    internal_rows = catalog.get("internal_data", [])
    files = input_files(root)
    if not files:
        raise ValueError("no object files or machine-code archives below the selected directory")
    inputs = []
    symbols = []
    globals_seen = []
    for row in rows:
        symbols.append({"id": row["id"], "qualified_name": row["qualified_name"],
                        "msvc_export_prefix": row["msvc_export_prefix"],
                        "itanium_prefix": itanium_prefix(row),
                        "definitions": []})
    for row in global_rows:
        globals_seen.append({"id": row["id"], "qualified_name": row["qualified_name"],
                             "msvc_symbol": row["msvc_symbol"],
                             "itanium_symbol": row["itanium_symbol"],
                             "macho_symbol": row["macho_symbol"],
                             "occurrences": []})
    accessors_seen = internal_accessors(internal_rows)
    by_prefix = {}
    for index, row in enumerate(rows):
        for prefix in object_prefixes(row):
            if prefix in by_prefix:
                raise ValueError(f"duplicate Unreal object symbol prefix: {prefix}")
            by_prefix[prefix] = index
    global_spell = {}
    for index, row in enumerate(global_rows):
        for spelling in global_spellings(row):
            if spelling in global_spell:
                raise ValueError(f"duplicate Unreal global symbol spelling: {spelling}")
            global_spell[spelling] = index
    global_inputs = []
    for path in files:
        try:
            names = coff_symbols.code_symbols(path)
            all_names = coff_symbols.symbol_names(path)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        matched = {}
        for prefix, index in by_prefix.items():
            found = sorted(name for name in names if name.startswith(prefix))
            if found:
                matched[prefix] = found
        global_found = {}
        for spelling, index in global_spell.items():
            if spelling in all_names:
                global_found.setdefault(global_rows[index]["id"], []).append(spelling)
        accessor_found = {}
        for index, accessor in enumerate(accessors_seen):
            found = sorted(name for name in names
                           if accessor_match(name, accessor))
            if found:
                accessor_found[index] = found
        if not matched and not global_found and not accessor_found:
            continue
        relative = path.relative_to(root).as_posix()
        record = {"path": relative, "size": path.stat().st_size,
                  "sha256": sha256(path), "symbols": {}}
        for prefix, found in sorted(matched.items()):
            index = by_prefix[prefix]
            row = rows[index]
            record["symbols"][row["id"]] = found
            symbols[index]["definitions"].append({"input": relative, "names": found})
        if matched:
            inputs.append(record)
        if global_found:
            record["globals"] = {key: sorted(value) for key, value in sorted(global_found.items())}
            for global_id, found in global_found.items():
                index = next(i for i, row in enumerate(global_rows) if row["id"] == global_id)
                globals_seen[index]["occurrences"].append({"input": relative, "names": sorted(found)})
        if accessor_found:
            record["internal_accessors"] = {
                accessors_seen[index]["name"]: found
                for index, found in sorted(accessor_found.items())}
            for index, found in accessor_found.items():
                accessors_seen[index]["occurrences"].append({"input": relative,
                                                             "names": sorted(found)})
        if global_found or accessor_found:
            global_inputs.append(record)
    for row in symbols:
        row["status"] = "definitions_present" if row["definitions"] else "missing"
    for row in globals_seen:
        row["status"] = "symbols_present" if row["occurrences"] else "missing"
    for row in accessors_seen:
        row["status"] = "symbols_present" if row["occurrences"] else "missing"
    return {"format_version": 1, "kind": "unreal_object_scan",
            "root": str(root), "candidate_files": len(files),
            "inputs": inputs, "global_inputs": global_inputs,
            "symbols": symbols, "globals": globals_seen,
            "internal_accessors": accessors_seen}


def scan_inputs(result, root):
    return [root / row["path"] for row in result["inputs"]]


def scan_global_inputs(result, root):
    return [root / row["path"] for row in result.get("global_inputs", [])]


def module_input_records(files, root):
    return [{"path": path.relative_to(root).as_posix(),
             "size": path.stat().st_size, "sha256": sha256(path)}
            for path in files]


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


def data_names(line):
    fields = line.split()
    return [fields[index + 1] for index, field in enumerate(fields[:-1])
            if DATA_NAME.fullmatch(field)]


def local_data_names(line):
    fields = line.split()
    return [fields[index + 1] for index, field in enumerate(fields[:-1])
            if LOCAL_DATA_NAME.fullmatch(field)]


def internal_anchor_names(scan_result):
    names = []
    for row in scan_result.get("internal_accessors", []):
        for occurrence in row.get("occurrences", []):
            for name in occurrence["names"]:
                if name not in names:
                    names.append(name)
    return names


def global_lines(lines, symbols):
    return [line for line in lines
            if local_data_names(line)
            or any(name in global_spellings(row)
                   for name in data_names(line) for row in symbols)]


def internal_coverage(lines, rows):
    accessors = internal_accessors(rows)
    covered = {row["id"]: set() for row in rows}
    for line in lines:
        for relation in local_data_names(line):
            anchor = relation.split(":", 1)[-1]
            for accessor in accessors:
                if accessor_match(anchor, accessor):
                    covered[accessor["data_id"]].add(accessor["name"])
    return covered


def global_coverage(lines, symbols):
    covered = {row["id"]: set() for row in symbols}
    for line in lines:
        for name in data_names(line):
            for row in symbols:
                if name in global_spellings(row):
                    covered[row["id"]].add(name)
    return covered


def run_sigmaker(sigmaker, inputs, machine, tail, output, data_references=False,
                 local_data_anchors=(), references=True):
    command = [str(sigmaker), "sigmaker", *map(str, inputs),
               "-o", str(output), "--machine", machine,
               "--tail", str(tail)]
    if data_references:
        command += ["--contextual", "--data-references"]
        for anchor in local_data_anchors:
            command += ["--local-data-anchor", anchor]
    elif references:
        command.append("--references")
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f"neverd sigmaker failed ({result.returncode}): {detail}")
    return result.stdout.strip()


def compact_tail0_lines(lines):
    """Drop lines a compact zero-tail PAT cannot represent.

    Mach-O objects may contain routine symbols with whitespace or other
    characters outside the whitespace-delimited PAT name syntax.  Current
    sigmaker releases write those raw names, corrupting the line.  A compact
    zero-tail line has only opening fields and public-name pairs, so any
    trailing/non-conforming token proves the line is unrepresentable rather
    than a real tail.
    """

    valid = []
    dropped = 0
    for text in lines:
        tokens = text.split()
        index = 4
        representable = len(tokens) >= 6
        while representable and index < len(tokens):
            offset = tokens[index]
            if (not offset.startswith(":") or len(offset) != 5 or
                    any(char not in "0123456789abcdefABCDEF" for char in offset[1:]) or
                    index + 1 >= len(tokens)):
                representable = False
                break
            index += 2
        if representable and index == len(tokens):
            valid.append(text)
        else:
            dropped += 1
    return valid, dropped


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


def merge_modules(inputs, sigmaker, output, neverd_source=None):
    sigmaker = sigmaker.resolve()
    output = output.resolve()
    if not sigmaker.is_file():
        raise ValueError(f"not a neverd executable: {sigmaker}")
    if not output.parent.is_dir():
        raise ValueError(f"output directory does not exist: {output.parent}")
    paths = [path.resolve() for path in inputs]
    if not paths:
        raise ValueError("no module PAT inputs selected")
    for path in paths:
        if not path.is_file():
            raise ValueError(f"module PAT input does not exist: {path}")
    builder, builder_script = load_settler(sigmaker, neverd_source)
    generated_lines = []
    records = []
    for path in paths:
        lines = [line.rstrip("\n") for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        generated_lines.extend(lines)
        records.append({"path": path.name, "size": path.stat().st_size,
                        "sha256": sha256(path), "lines": len(lines)})
    lines, settlement = settle_lines(generated_lines, builder)
    if not lines:
        raise ValueError("no collision-safe lines remain after merging the Unreal module PAT inputs")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verify(sigmaker, output)
    record = {"format_version": 1, "kind": "unreal_module_pat_merge",
              "sigmaker_sha256": sha256(sigmaker),
              "collision_settler": "neverd/scripts/signatures/build_msvc_signatures.py",
              "collision_settler_sha256": sha256(builder_script),
              "generated_lines": len(generated_lines), "settlement": settlement,
              "output_lines": len(lines), "inputs": records}
    manifest = output.with_suffix(".sources.json")
    manifest.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return {"status": "merged", "output": str(output), "manifest": str(manifest),
            "inputs": len(paths), "lines": len(lines)}


def generate_module(root, sigmaker, output, machine, tail, neverd_source=None,
                  compact=False):
    root = root.resolve()
    sigmaker = sigmaker.resolve()
    output = output.resolve()
    if not sigmaker.is_file():
        raise ValueError(f"not a neverd executable: {sigmaker}")
    if not output.parent.is_dir():
        raise ValueError(f"output directory does not exist: {output.parent}")
    inputs = input_files(root)
    if not inputs:
        raise ValueError("no object files or machine-code archives below the selected directory")
    builder, builder_script = load_settler(sigmaker, neverd_source)
    summary = run_sigmaker(sigmaker, inputs, machine, tail, output,
                           references=not compact)
    summary = summary.replace(str(output), output.name)
    generated_lines = [line.rstrip("\n")
                       for line in output.read_text(encoding="utf-8").splitlines()
                       if line.strip()]
    raw_generated_lines = len(generated_lines)
    dropped_unrepresentable = 0
    if compact and tail == 0:
        generated_lines, dropped_unrepresentable = compact_tail0_lines(generated_lines)
    lines, settlement = settle_lines(generated_lines, builder)
    if not lines:
        raise ValueError("sigmaker wrote no collision-safe lines for the Unreal module objects")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verify(sigmaker, output)
    record = {"format_version": 1, "kind": "unreal_module_pat_sources",
              "machine": machine, "tail": tail, "compact": compact,
              "dropped_unrepresentable_lines": dropped_unrepresentable,
              "sigmaker_sha256": sha256(sigmaker),
              "collision_settler": "neverd/scripts/signatures/build_msvc_signatures.py",
              "collision_settler_sha256": sha256(builder_script),
              "sigmaker_summary": summary, "generated_lines": raw_generated_lines,
              "representable_lines": len(generated_lines),
              "settlement": settlement, "output_lines": len(lines),
              "candidate_files": len(inputs),
              "inputs": module_input_records(inputs, root)}
    manifest = output.with_suffix(".sources.json")
    manifest.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return {"status": "generated", "output": str(output),
            "manifest": str(manifest), "inputs": len(inputs),
            "lines": len(lines)}


def generate_globals(root, sigmaker, output, machine, tail, require_all,
                     neverd_source=None):
    root = root.resolve()
    sigmaker = sigmaker.resolve()
    output = output.resolve()
    if not sigmaker.is_file():
        raise ValueError(f"not a neverd executable: {sigmaker}")
    if not output.parent.is_dir():
        raise ValueError(f"output directory does not exist: {output.parent}")
    result = scan(root)
    inputs = scan_global_inputs(result, root)
    if not inputs:
        raise ValueError("no cataloged Unreal global symbols found in object input")
    catalog = unreal_db.load("symbols.json")
    rows = catalog.get("globals", [])
    internal_rows = catalog.get("internal_data", [])
    if not rows:
        raise ValueError("Unreal symbols catalog has no globals")
    builder, builder_script = load_settler(sigmaker, neverd_source)
    anchors = internal_anchor_names(result)
    summary = run_sigmaker(sigmaker, inputs, machine, tail, output,
                           data_references=True, local_data_anchors=anchors)
    summary = summary.replace(str(output), output.name)
    generated_lines = [line.rstrip("\n")
                       for line in output.read_text(encoding="utf-8").splitlines()
                       if line.strip()]
    lines, settlement = settle_lines(generated_lines, builder)
    lines = global_lines(lines, rows)
    if not lines:
        raise ValueError("sigmaker wrote no data-reference lines for cataloged Unreal globals or accessors")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verify(sigmaker, output)
    found = global_coverage(lines, rows)
    internal_found = internal_coverage(lines, internal_rows)
    covered = sorted(row["id"] for row in rows if found[row["id"]])
    missing = sorted(row["id"] for row in rows if not found[row["id"]])
    if require_all and missing:
        raise ValueError("cataloged Unreal globals missing PAT coverage: " + ", ".join(missing))
    record = {"format_version": 1, "kind": "unreal_globals_pat_sources",
              "machine": machine, "tail": tail,
              "sigmaker_sha256": sha256(sigmaker),
              "collision_settler": "neverd/scripts/signatures/build_msvc_signatures.py",
              "collision_settler_sha256": sha256(builder_script),
              "sigmaker_summary": summary, "generated_lines": len(generated_lines),
              "settlement": settlement, "output_lines": len(lines),
              "inputs": result["global_inputs"], "scan_globals": result["globals"],
              "scan_internal_accessors": result.get("internal_accessors", []),
              "local_data_anchors": anchors,
              "covered_globals": covered, "missing_globals": missing,
              "covered_names": {key: sorted(value) for key, value in sorted(found.items()) if value},
              "covered_internal_data": {key: sorted(value) for key, value in sorted(internal_found.items()) if value}}
    manifest = output.with_suffix(".sources.json")
    manifest.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return {"status": "generated", "output": str(output),
            "manifest": str(manifest), "inputs": len(inputs),
            "lines": len(lines), "covered": len(covered),
            "covered_internal_accessors": sum(map(len, internal_found.values())),
            "missing_globals": missing}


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
    merge_gen = modes.add_parser("merge-modules",
                                 help="merge versioned module packs with cross-pack collision settlement")
    merge_gen.add_argument("inputs", type=Path, nargs="+")
    merge_gen.add_argument("--sigmaker", type=Path, required=True,
                           help="trusted neverd executable; its sigmaker subcommand is used")
    merge_gen.add_argument("--output", type=Path, required=True)
    merge_gen.add_argument("--neverd-source", type=Path,
                           help="NeverD source checkout containing scripts/signatures/build_msvc_signatures.py")
    module_gen = modes.add_parser("generate-module",
                                  help="build and verify signatures for every preserved module object")
    module_gen.add_argument("root", type=Path)
    module_gen.add_argument("--sigmaker", type=Path, required=True,
                            help="trusted neverd executable; its sigmaker subcommand is used")
    module_gen.add_argument("--output", type=Path, required=True)
    module_gen.add_argument("--machine", default="x64")
    module_gen.add_argument("--tail", type=int, default=FULL_COVERAGE_TAIL)
    module_gen.add_argument("--compact", action="store_true",
                            help="omit reference annotations for a smaller broad-coverage pack")
    module_gen.add_argument("--neverd-source", type=Path,
                            help="NeverD source checkout containing scripts/signatures/build_msvc_signatures.py")
    globals_gen = modes.add_parser("generate-globals",
                                   help="build and verify global data-reference signatures")
    globals_gen.add_argument("root", type=Path)
    globals_gen.add_argument("--sigmaker", type=Path, required=True,
                             help="trusted neverd executable; its sigmaker subcommand is used")
    globals_gen.add_argument("--output", type=Path, required=True)
    globals_gen.add_argument("--machine", default="x64")
    globals_gen.add_argument("--tail", type=int, default=FULL_COVERAGE_TAIL)
    globals_gen.add_argument("--require-all", action="store_true",
                             help="fail unless every cataloged global has at least one data reference")
    globals_gen.add_argument("--neverd-source", type=Path,
                             help="NeverD source checkout containing scripts/signatures/build_msvc_signatures.py")
    args = parser.parse_args()
    if args.mode == "scan":
        result = scan(args.root)
    elif args.mode == "generate":
        result = generate(args.root, args.sigmaker, args.output, args.machine,
                          args.tail, args.catalog_only, args.require_all,
                          args.neverd_source)
    elif args.mode == "merge-modules":
        result = merge_modules(args.inputs, args.sigmaker, args.output,
                               args.neverd_source)
    elif args.mode == "generate-module":
        result = generate_module(args.root, args.sigmaker, args.output,
                                 args.machine, args.tail, args.neverd_source,
                                 args.compact)
    else:
        result = generate_globals(args.root, args.sigmaker, args.output,
                                  args.machine, args.tail, args.require_all,
                                  args.neverd_source)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc))
