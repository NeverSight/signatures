#!/usr/bin/env python3
"""Query offline Unreal file fingerprints and component version evidence."""
from __future__ import annotations

import argparse
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import unreal_pe

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "engines/unreal"
TAG = bytes.fromhex("c1832a9e")


def load(name):
    data = json.loads((DATABASE / name).read_text(encoding="utf-8"))
    if data["format_version"] != 1:
        raise ValueError(f"unsupported format in {name}")
    return data


def serialization(series, generation, value):
    matches = {s: [key for key, number in values.items() if value == number]
               for s, values in series.items()
               if s.startswith(f"{generation}.") and value in values.values()}
    disputed = [s for s in matches if len(set(series[s].values())) > 1]
    status = "unknown"
    if matches:
        status = "ambiguous" if len(matches) > 1 or disputed else "candidate"
    return {"status": status, "field": f"FileVersionUE{generation}", "value": value,
            "candidates": list(matches), "support": matches, "disputed": disputed}


def package(head, series):
    # Read only the version prefix of a little-endian package summary.
    if len(head) < 32 or not head.startswith(TAG):
        return {"status": "unknown"}
    legacy, = struct.unpack_from("<i", head, 4)
    if legacy >= 0:
        return {"status": "unknown", "legacy_package_version": legacy & 65535,
                "licensee": legacy >> 16}
    # Restrict the reader to known layouts. Reject packed offset encodings.
    if legacy not in range(-9, -1):
        return {"status": "unknown"}
    pos = 8 if legacy == -4 else 12
    if pos == 12 and struct.unpack_from("<i", head, 8)[0] not in (0, 864):
        return {"status": "unknown"}
    ue4, = struct.unpack_from("<i", head, pos)
    ue5 = None
    if legacy <= -8:
        ue5, = struct.unpack_from("<i", head, pos + 4)
        pos += 4
    licensee, = struct.unpack_from("<i", head, pos + 4)
    evidence = {"legacy": legacy, "ue4": ue4, "ue5": ue5, "licensee": licensee}
    if licensee or not ue4 or (ue5 is not None and (ue4 != 522 or not ue5)):
        return {"status": "unknown", "package": evidence}
    result = serialization(series, 5, ue5) if ue5 is not None else serialization(series, 4, ue4)
    return {**result, "package": evidence}


def manifest(data, series):
    try:
        obj = json.loads(data.decode("utf-8-sig"))
        numbers = [obj[k] for k in ("MajorVersion", "MinorVersion", "PatchVersion", "Changelist")]
        if (not all(type(v) is int and 0 <= v <= 0xFFFFFFFF for v in numbers)
                or not isinstance(obj.get("BranchName"), str)):
            return {"status": "unknown"}
        major, minor, patch, cl = numbers
        label = f"{major}.{minor}"
        if label in series:
            return {"status": "build_declaration", "version": f"{label}.{patch}",
                    "changelist": cl or None, "branch": obj["BranchName"]}
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    return {"status": "unknown"}


def lookup(db, digest):
    for key, status in (("files", "exact_file"), ("controls", "out_of_scope")):
        for row in db[key]:
            if row["sha256"] == digest:
                return {"status": status, "record": row}
    return {"status": "unknown"}


def symbol_query(db, text):
    needle = text.casefold()
    matches = []
    for row in db["functions"]:
        if any(needle in str(row[key]).casefold()
               for key in ("id", "feature", "name", "qualified_name")):
            matches.append({**row, "symbol_kind": "function"})
    for row in db.get("globals", []):
        if any(needle in str(row[key]).casefold()
               for key in ("id", "feature", "name", "qualified_name")):
            matches.append({**row, "symbol_kind": "global"})
    return matches


def symbol_evidence(db, names, lane):
    if names is None:
        return {"status": "unknown", "matches": []}
    matches = []
    for row in db["functions"]:
        prefix = row["msvc_export_prefix"]
        found = sorted(name for name in names if name.startswith(prefix))
        if found:
            matches.append({"id": row["id"],
                            "qualified_name": row["qualified_name"],
                            "feature": row["feature"],
                            "symbol_kind": "function",
                            "symbols": found})
    for row in db.get("globals", []):
        spellings = {row[key]
                     for key in ("msvc_symbol", "itanium_symbol", "macho_symbol")
                     if row.get(key)}
        found = sorted(spellings & set(names))
        if found:
            matches.append({"id": row["id"],
                            "qualified_name": row["qualified_name"],
                            "feature": row["feature"],
                            "symbol_kind": "global",
                            "type": row["type"],
                            "symbols": found})
    return {"status": lane + "_prefix" if matches else "unknown",
            "matches": matches}


def inspect(path, db, series, symbols=None):
    if not path.is_file():
        raise ValueError(f"expected a regular file: {path}")
    with path.open("rb") as stream:
        head = stream.read(65536)
        sha = hashlib.sha256(head)
        size = len(head)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
            size += len(chunk)
        digest = sha.hexdigest()
        result = lookup(db, digest)
        if result["status"] == "unknown":
            if head.startswith(TAG):
                result = package(head, series)
            elif head.startswith(b"MZ"):
                result = unreal_pe.classify(unreal_pe.fields(stream), series)
            elif path.name.lower() == "build.version" and size == len(head):
                result = manifest(head, series)
        if symbols is not None and head.startswith(b"MZ"):
            exports = symbol_evidence(symbols, unreal_pe.exports(stream), "export")
            imported = unreal_pe.imports(stream)
            imports = symbol_evidence(
                symbols, None if imported is None else [row["name"] for row in imported],
                "import")
            lanes = {key: value for key, value in
                     (("exports", exports), ("imports", imports)) if value["matches"]}
            if lanes:
                result["unreal_symbols"] = {"status": "symbol_names", "lanes": lanes}
        return {"file": str(path), "sha256": digest, "size": size, **result}


@lru_cache(maxsize=1)
def api_history():
    return load("public-api-history.json")


def api_records(catalog, series):
    """Yield only observations for the selected series and evidence type."""
    if series == "UE3/UDK":
        udk = catalog["udk"]
        for method, group in udk["methods"].items():
            yield {"name": udk["owner"] + "." + method, "group": group,
                   "evidence": "udk_guide", "source": udk["source"]}
        return

    snapshot = catalog["snapshot"]
    current = snapshot["version"].rsplit(".", 1)[0]
    base = f'{snapshot["repository"]}/blob/{snapshot["revision"]}/'
    history = api_history()
    previous = history["snapshots"].get(series)
    if previous:
        prefix = f'{snapshot["repository"]}/blob/{previous["revision"]}/'
    for owner, entry in catalog["owners"].items():
        page = entry["documentation"].get(series)
        for method, fields in entry["methods"].items():
            record = {"name": owner + "::" + method, "group": fields["group"]}
            if series == current:
                yield {**record, "evidence": "public_header", "module": entry["module"],
                       "source": base + entry["header"], "version": snapshot["version"],
                       "declarations": fields["declarations"]}
                continue
            historical = None
            if previous:
                variants = history["methods"].get(record["name"], [])
                declarations = [{**v["declaration"], "line": v["lines"][series]}
                                for v in variants if series in v["lines"]]
                if declarations:
                    header = previous.get("headers", {}).get(owner, entry["header"])
                    historical = {"evidence": "development_header", "module": entry["module"],
                                  "version": previous["version"], "source": prefix + header,
                                  "version_source": prefix + history["version_header"],
                                  "declarations": sorted(declarations, key=lambda d: d["line"])}
            if page and method in page["methods"]:
                if historical:
                    record["development_snapshot"] = historical
                yield {**record, "evidence": "documented_name", "source": page["url"]}
            elif historical:
                yield {**record, **historical}


def api_query(catalog, name, series):
    key = "".join(name.casefold().split())
    if name and not key:
        raise ValueError("empty API name")
    aliases = catalog["aliases"]
    alias = next((k for k in aliases if k.casefold() == key), None)
    groups = aliases.get(alias, [])
    if isinstance(groups, str):
        groups = aliases[groups]
    matches = []
    for row in api_records(catalog, series):
        full = row["name"].casefold()
        short = full.split("::")[-1].split(".")[-1]
        if not key or key in (full, short) or row["group"] in groups:
            matches.append(row)
    return {"series": series, "query": name, "alias": alias,
            "status": "observed" if matches else "unverified", "matches": matches}


def api_coverage(catalog, name):
    inventory = json.loads((ROOT / "docs/unreal-release-inventory.json").read_text(encoding="utf-8"))
    result = []
    for item in inventory["release_series"]:
        report = api_query(catalog, name, item["series"])
        result.append({"series": item["series"], "status": report["status"],
                       "names": [row["name"] for row in report["matches"]]})
    return {"query": name, "coverage": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    query = commands.add_parser("package", help="query serialization defaults")
    query.add_argument("generation", type=int, choices=[4, 5])
    query.add_argument("value", type=int)
    commands.add_parser("sha256", help="look up one file digest").add_argument("digest")
    commands.add_parser("symbol", help="query official API metadata").add_argument("query")
    commands.add_parser("file", help="inspect files independently").add_argument(
        "paths", nargs="+", type=Path)
    api = commands.add_parser("api", help="look up public API evidence by name")
    api.add_argument("name", nargs="?", default="", help="method, qualified name or alias")
    modes = api.add_mutually_exclusive_group()
    modes.add_argument("--series", help="release series, e.g. 4.27, 5.9 or UE3/UDK")
    modes.add_argument("--coverage", action="store_true", help="show all inventoried series")
    args = parser.parse_args()
    if args.command == "api":
        catalog = load("public-api.json")
        if args.coverage:
            result = api_coverage(catalog, args.name)
        else:
            series = args.series or catalog["snapshot"]["version"].rsplit(".", 1)[0]
            result = api_query(catalog, args.name, series)
        print(json.dumps(result, indent=2))
        return
    series = load("serialization.json")["series"]
    db = load("fingerprints.json")
    symbols = load("symbols.json")
    if args.command == "package":
        result = serialization(series, args.generation, args.value)
    elif args.command == "sha256":
        if not re.fullmatch("[a-fA-F0-9]{64}", args.digest):
            parser.error("expected a SHA-256 digest of 64 hexadecimal digits")
        result = lookup(db, args.digest.lower())
    elif args.command == "symbol":
        result = symbol_query(symbols, args.query)
    else:
        result = [inspect(path, db, series, symbols) for path in args.paths]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
