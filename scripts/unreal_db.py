#!/usr/bin/env python3
"""Query offline Unreal file fingerprints and component version evidence."""
from __future__ import annotations

import argparse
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
    return [row for row in db["functions"]
            if any(needle in str(row[key]).casefold()
                   for key in ("id", "feature", "name", "qualified_name"))]


def symbol_evidence(db, exports):
    if exports is None:
        return {"status": "unknown"}
    matches = []
    for row in db["functions"]:
        prefix = row["msvc_export_prefix"]
        names = sorted(name for name in exports if name.startswith(prefix))
        if names:
            matches.append({"id": row["id"],
                            "qualified_name": row["qualified_name"],
                            "feature": row["feature"],
                            "exports": names})
    return {"status": "export_prefix" if matches else "unknown",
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
            evidence = symbol_evidence(symbols, unreal_pe.exports(stream))
            if evidence["status"] != "unknown" or evidence.get("matches"):
                result["unreal_symbols"] = evidence
        return {"file": str(path), "sha256": digest, "size": size, **result}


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
    args = parser.parse_args()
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
