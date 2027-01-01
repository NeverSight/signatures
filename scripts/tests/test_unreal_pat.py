"""Tests for unreal_pat.py."""

from __future__ import annotations

import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import unreal_pat  # noqa: E402

CODE = 0x60000020
DATA = 0xC0000040
PROCESS_EVENT = "?ProcessEvent@UObject@@UEAAXPEAVUFunction@@PEAX@Z"
PROJECT = "?ProjectWorldToScreen@UGameplayStatics@@SA_NPEBVAPlayerController@@AEBVFVector@@AEAV?$TVector2@N@@_N@Z"


def symbol(name: bytes, section: int, storage: int, strings: bytearray) -> bytes:
    if len(name) <= 8:
        field = name.ljust(8, b"\x00")
    else:
        field = struct.pack("<II", 0, 4 + len(strings))
        strings += name + b"\x00"
    return field + struct.pack("<IhHBB", 0, section, 0x20, storage, 0)


def coff_object(names) -> bytes:
    strings = bytearray()
    records = [symbol(name.encode("ascii"), 1, 2, strings) for name in names]
    sections = [(b".text$mn", CODE), (b".data", DATA)]
    table = 20 + 40 * len(sections)
    header = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, table, len(records), 0, 0)
    body = b"".join(
        name.ljust(8, b"\x00") + b"\x00" * 28 + struct.pack("<I", flags)
        for name, flags in sections
    )
    return header + body + b"".join(records) + struct.pack("<I", 4 + len(strings)) + bytes(strings)


def line(*names, body="40534883EC20"):
    public = " ".join(":0000 " + name for name in names)
    return body + " 00 0000 0020 " + public


def write_fake_neverd(root, lines):
    checkout = root / "neverd-source"
    builder = checkout / "scripts/signatures/build_msvc_signatures.py"
    builder.parent.mkdir(parents=True)
    builder.write_text(
        "from dataclasses import dataclass\n"
        "class BuildError(RuntimeError): pass\n"
        "@dataclass\n"
        "class Result:\n"
        "    texts: list\n"
        "    duplicates: int = 0\n"
        "    merged_aliases: int = 0\n"
        "    conflicting_groups: int = 0\n"
        "    conflicting_lines: int = 0\n"
        "    distinguished_lines: int = 0\n"
        "    dropped_across_files: int = 0\n"
        "    dropped_covered: int = 0\n"
        "def fold(lines):\n"
        "    groups = {}\n"
        "    for text in lines:\n"
        "        groups.setdefault(text.split()[0], []).append(text)\n"
        "    return Result([group[0] for group in groups.values() if len(group) == 1])\n"
        "def settle_directory(results):\n"
        "    pass\n",
        encoding="utf-8")
    fake = checkout / "build/bin/neverd"
    fake.parent.mkdir(parents=True)
    fake.write_text(
        "#!/bin/sh\n"
        "out=\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = -o ]; then out=$2; fi\n"
        "  shift\n"
        "done\n"
        "if [ -n \"$out\" ]; then\n"
        "  printf '%s\n' " + " ".join("'" + text + "'" for text in lines) + " > \"$out\"\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return fake


class UnrealPatTests(unittest.TestCase):
    def test_scan_finds_cataloged_definitions(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            objects = root / "Engine" / "Intermediate"
            objects.mkdir(parents=True)
            (objects / "UObject.obj").write_bytes(coff_object([PROCESS_EVENT, "?Other@@YAXXZ"]))
            (objects / "Other.obj").write_bytes(coff_object(["?Other@@YAXXZ"]))
            result = unreal_pat.scan(root)
            self.assertEqual(result["candidate_files"], 2)
            self.assertEqual(len(result["inputs"]), 1)
            self.assertEqual(result["inputs"][0]["path"], "Engine/Intermediate/UObject.obj")
            row = next(row for row in result["symbols"]
                       if row["id"] == "uobject_process_event")
            self.assertEqual(row["status"], "definitions_present")
            self.assertEqual(row["definitions"][0]["names"], [PROCESS_EVENT])
            missing = next(row for row in result["symbols"]
                           if row["id"] == "ugameplaystatics_project_world_to_screen")
            self.assertEqual(missing["status"], "missing")

    def test_public_names_and_catalog_lines(self):
        lines = [line(PROCESS_EVENT), line("?Unrelated@@YAXXZ"),
                 line(PROJECT, "?Alias@@YAXXZ") + " ^0008 ?Callee@@YAXXZ"]
        self.assertEqual(unreal_pat.public_names(lines[0]), [PROCESS_EVENT])
        rows = unreal_pat.unreal_db.load("symbols.json")["functions"]
        self.assertEqual(unreal_pat.catalog_lines(lines, rows), [lines[0], lines[2]])
        found = unreal_pat.coverage(lines, rows)
        self.assertEqual(found["uobject_process_event"], {PROCESS_EVENT})
        self.assertEqual(found["ugameplaystatics_project_world_to_screen"], {PROJECT})

    def test_generate_verifies_and_writes_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "GameplayStatics.obj").write_bytes(coff_object([PROJECT]))
            fake = write_fake_neverd(Path(scratch), [
                line(PROJECT), line("?Unrelated@@YAXXZ", body="48895C2408")])
            output = Path(scratch) / "unreal-api.pat"
            result = unreal_pat.generate(root, fake, output, "x64", 65535, True, False)
            self.assertEqual(result["lines"], 1)
            self.assertEqual(result["covered"], 1)
            self.assertNotIn("ugameplaystatics_project_world_to_screen", result["missing_symbols"])
            self.assertEqual(output.read_text(encoding="utf-8"), line(PROJECT) + "\n")
            manifest = json.loads((Path(scratch) / "unreal-api.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kind"], "unreal_api_pat_sources")
            self.assertEqual(manifest["generated_lines"], 2)
            self.assertEqual(manifest["output_lines"], 1)
            self.assertEqual(manifest["settlement"]["conflicting_lines"], 0)
            self.assertIn("collision_settler_sha256", manifest)
            self.assertEqual(manifest["covered_names"]["ugameplaystatics_project_world_to_screen"], [PROJECT])
            self.assertEqual(len(manifest["inputs"]), 1)
            self.assertNotIn("root", manifest)
            self.assertNotIn(str(output), manifest["sigmaker_summary"])

    def test_generate_requires_a_collision_settler(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "UObject.obj").write_bytes(coff_object([PROCESS_EVENT]))
            fake = Path(scratch) / "neverd"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            with self.assertRaisesRegex(ValueError, "collision settling requires"):
                unreal_pat.generate(root, fake, Path(scratch) / "x.pat",
                                    "x64", 65535, True, False)


if __name__ == "__main__":
    unittest.main()
