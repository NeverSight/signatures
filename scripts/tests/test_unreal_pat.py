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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unreal_pat  # noqa: E402
from test_coff_symbols import macho_object  # noqa: E402

CODE = 0x60000020
DATA = 0xC0000040
PROCESS_EVENT = "?ProcessEvent@UObject@@UEAAXPEAVUFunction@@PEAX@Z"
PROJECT = "?ProjectWorldToScreen@UGameplayStatics@@SA_NPEBVAPlayerController@@AEBVFVector@@AEAV?$TVector2@N@@_N@Z"
ITANIUM_PROCESS_EVENT = "_ZN7UObject12ProcessEventEP9UFunctionPv"
ITANIUM_PROJECT_CONST = ("_ZNK17APlayerController28ProjectWorldLocationToScreen"
                         "EN2UE4Math7TVectorIdEERNS1_8TVector2IdEEb")
GENGINE = "?GEngine@@3PEAVUEngine@@EA"
GUOBJECT_ARRAY = "?GUObjectArray@@3VFUObjectArray@@A"
GET_NAME_POOL = "?GetNamePool@@YAAEAVFNamePool@@XZ"
GET_NAME_POOL_POST_INIT = "?GetNamePoolPostInit@@YAAEAVFNamePool@@XZ"
GET_BLOCKS = "?GetBlocks@FNameDebugVisualizer@@QEAAPEAPEAEXZ"


def symbol(name: bytes, section: int, storage: int, strings: bytearray) -> bytes:
    if len(name) <= 8:
        field = name.ljust(8, b"\x00")
    else:
        field = struct.pack("<II", 0, 4 + len(strings))
        strings += name + b"\x00"
    return field + struct.pack("<IhHBB", 0, section, 0x20, storage, 0)


def coff_object(names) -> bytes:
    strings = bytearray()
    entries = [item if isinstance(item, tuple) else (item, 1) for item in names]
    records = [symbol(name.encode("ascii"), section, 2, strings)
               for name, section in entries]
    sections = [(b".text$mn", CODE), (b".data", DATA)]
    table = 20 + 40 * len(sections)
    header = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, table, len(records), 0, 0)
    body = b"".join(
        name.ljust(8, b"\x00") + b"\x00" * 28 + struct.pack("<I", flags)
        for name, flags in sections
    )
    return header + body + b"".join(records) + struct.pack("<I", 4 + len(strings)) + bytes(strings)


def elf_object(names) -> bytes:
    def aligned(value, alignment):
        return (value + alignment - 1) & ~(alignment - 1)

    text = b"\xc3"
    strtab = b"\x00" + b"".join(name.encode("ascii") + b"\x00" for name in names)
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    text_offset = 64
    symtab_offset = aligned(text_offset + len(text), 8)
    symbols = [b"\x00" * 24]
    cursor = 1
    for name in names:
        symbols.append(struct.pack("<IBBHQQ", cursor, 0x12, 0, 1, 0, len(text)))
        cursor += len(name.encode("ascii")) + 1
    symtab = b"".join(symbols)
    strtab_offset = symtab_offset + len(symtab)
    shstrtab_offset = strtab_offset + len(strtab)
    shoff = aligned(shstrtab_offset + len(shstrtab), 8)
    image = bytearray(shoff + 5 * 64)
    image[:16] = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 1, 62, 1, 0, 0, shoff, 0,
                     64, 0, 0, 64, 5, 4)
    image[text_offset:text_offset + len(text)] = text
    image[symtab_offset:symtab_offset + len(symtab)] = symtab
    image[strtab_offset:strtab_offset + len(strtab)] = strtab
    image[shstrtab_offset:shstrtab_offset + len(shstrtab)] = shstrtab

    def section(index, name, kind, flags, offset, size, link=0, info=0,
                alignment=1, entsize=0):
        struct.pack_into("<IIQQQQIIQQ", image, shoff + index * 64,
                         shstrtab.index(name), kind, flags, 0, offset, size,
                         link, info, alignment, entsize)

    section(1, b".text\x00", 1, 0x6, text_offset, len(text))
    section(2, b".symtab\x00", 2, 0, symtab_offset, len(symtab),
            link=3, info=1, alignment=8, entsize=24)
    section(3, b".strtab\x00", 3, 0, strtab_offset, len(strtab))
    section(4, b".shstrtab\x00", 3, 0, shstrtab_offset, len(shstrtab))
    return bytes(image)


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
            self.assertEqual(result["global_inputs"], [])
            self.assertEqual({row["status"] for row in result["globals"]}, {"missing"})

    def test_scan_finds_cataloged_linux_definitions(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "UObject.o").write_bytes(
                elf_object([ITANIUM_PROCESS_EVENT, ITANIUM_PROJECT_CONST]))
            (root / "Other.o").write_bytes(elf_object(["_Z5Otherv"]))
            result = unreal_pat.scan(root)
            self.assertEqual(result["candidate_files"], 2)
            self.assertEqual(len(result["inputs"]), 1)
            row = next(row for row in result["symbols"]
                       if row["id"] == "uobject_process_event")
            self.assertEqual(row["itanium_prefix"], "_ZN7UObject12ProcessEvent")
            self.assertEqual(row["status"], "definitions_present")
            self.assertEqual(row["definitions"][0]["names"], [ITANIUM_PROCESS_EVENT])
            const_row = next(row for row in result["symbols"]
                             if row["id"] == "aplayercontroller_project_world_location_to_screen")
            self.assertEqual(const_row["itanium_prefix"],
                             "_ZNK17APlayerController28ProjectWorldLocationToScreen")
            self.assertEqual(const_row["status"], "definitions_present")
            self.assertEqual(const_row["definitions"][0]["names"], [ITANIUM_PROJECT_CONST])


    def test_scan_finds_cataloged_global_symbols(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "Engine.obj").write_bytes(coff_object([(GENGINE, 2)]))
            (root / "Consumer.obj").write_bytes(coff_object([(GUOBJECT_ARRAY, 0)]))
            result = unreal_pat.scan(root)
            self.assertEqual(result["inputs"], [])
            self.assertEqual([row["path"] for row in result["global_inputs"]],
                             ["Consumer.obj", "Engine.obj"])
            rows = {row["id"]: row for row in result["globals"]}
            self.assertEqual(rows["gengine"]["status"], "symbols_present")
            self.assertEqual(rows["gengine"]["occurrences"][0]["names"], [GENGINE])
            self.assertEqual(rows["guobjectarray"]["status"], "symbols_present")
            self.assertEqual(rows["guobjectarray"]["occurrences"][0]["names"],
                             [GUOBJECT_ARRAY])
            self.assertEqual(rows["gworld"]["status"], "missing")

    def test_scan_finds_name_pool_accessors(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "Core.obj").write_bytes(
                coff_object([(GET_NAME_POOL, 1), (GET_NAME_POOL_POST_INIT, 1)]))
            result = unreal_pat.scan(root)
            self.assertEqual([row["path"] for row in result["global_inputs"]],
                             ["Core.obj"])
            rows = {row["name"]: row for row in result["internal_accessors"]}
            self.assertEqual(rows["GetNamePool"]["status"], "symbols_present")
            self.assertEqual(rows["GetNamePool"]["occurrences"][0]["names"],
                             [GET_NAME_POOL])
            self.assertEqual(rows["GetNamePoolPostInit"]["occurrences"][0]["names"],
                             [GET_NAME_POOL_POST_INIT])
            self.assertEqual(unreal_pat.internal_anchor_names(result),
                             [GET_NAME_POOL, GET_NAME_POOL_POST_INIT])

    def test_scan_finds_exported_name_pool_anchor(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "Core.obj").write_bytes(coff_object([(GET_BLOCKS, 1)]))
            result = unreal_pat.scan(root)
            rows = {row["name"]: row for row in result["internal_accessors"]}
            row = rows["FNameDebugVisualizer::GetBlocks"]
            self.assertEqual(row["kind"], "anchor_functions")
            self.assertEqual(row["status"], "symbols_present")
            self.assertEqual(row["occurrences"][0]["names"], [GET_BLOCKS])
            self.assertEqual(unreal_pat.internal_anchor_names(result), [GET_BLOCKS])

    def test_scan_rejects_undefined_name_pool_anchor_references(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "Reference.obj").write_bytes(coff_object([(GET_BLOCKS, 0)]))
            result = unreal_pat.scan(root)
            rows = {row["name"]: row for row in result["internal_accessors"]}
            self.assertEqual(rows["FNameDebugVisualizer::GetBlocks"]["status"], "missing")
            self.assertEqual(result["global_inputs"], [])
            self.assertEqual(unreal_pat.internal_anchor_names(result), [])

    def test_scan_finds_cataloged_macho_definitions(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "UObject.o").write_bytes(
                macho_object())
            result = unreal_pat.scan(root)
            row = next(row for row in result["symbols"]
                       if row["id"] == "uobject_process_event")
            self.assertEqual(row["status"], "definitions_present")
            self.assertEqual(row["definitions"][0]["names"],
                             ["__ZN7UObject12ProcessEventEP9UFunctionPv"])

    def test_public_names_and_catalog_lines(self):
        lines = [line(PROCESS_EVENT), line("?Unrelated@@YAXXZ"),
                 line(PROJECT, "?Alias@@YAXXZ") + " ^0008 ?Callee@@YAXXZ",
                 line(ITANIUM_PROCESS_EVENT), line("_" + ITANIUM_PROCESS_EVENT)]
        self.assertEqual(unreal_pat.public_names(lines[0]), [PROCESS_EVENT])
        rows = unreal_pat.unreal_db.load("symbols.json")["functions"]
        self.assertEqual(unreal_pat.catalog_lines(lines, rows), [lines[0], lines[2], lines[3], lines[4]])
        found = unreal_pat.coverage(lines, rows)
        self.assertEqual(found["uobject_process_event"],
                         {PROCESS_EVENT, ITANIUM_PROCESS_EVENT, "_" + ITANIUM_PROCESS_EVENT})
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

    def test_global_lines_and_coverage(self):
        rows = unreal_pat.unreal_db.load("symbols.json")["globals"]
        global_line = line("?ReadEngine@@YAHXZ") + \
            " !refs :0000 ?ReadEngine@@YAHXZ &0007 " + GENGINE
        other_line = line("?Other@@YAXXZ", body="48895C2408") + \
            " !refs :0000 ?Other@@YAXXZ &0007 ?OtherData@@3HA"
        self.assertEqual(unreal_pat.data_names(global_line), [GENGINE])
        self.assertEqual(unreal_pat.global_lines([global_line, other_line], rows),
                         [global_line])
        found = unreal_pat.global_coverage([global_line, other_line], rows)
        self.assertEqual(found["gengine"], {GENGINE})
        self.assertEqual(found["guobjectarray"], set())

    def test_local_accessor_lines_and_coverage(self):
        rows = unreal_pat.unreal_db.load("symbols.json")["globals"]
        internal_rows = unreal_pat.unreal_db.load("symbols.json")["internal_data"]
        relation = "00000003:" + GET_NAME_POOL
        accessor_line = line(GET_NAME_POOL) + \
            " !refs :0000 " + GET_NAME_POOL + " %0007 " + relation
        self.assertEqual(unreal_pat.local_data_names(accessor_line), [relation])
        self.assertEqual(unreal_pat.global_lines([accessor_line], rows),
                         [accessor_line])
        found = unreal_pat.internal_coverage([accessor_line], internal_rows)
        self.assertEqual(found["fname_name_pool"], {"GetNamePool"})

    def test_generate_globals_verifies_and_writes_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "Engine.obj").write_bytes(coff_object([(GENGINE, 2)]))
            output = Path(scratch) / "unreal-globals.pat"
            global_line = line("?ReadEngine@@YAHXZ") + \
                " !refs :0000 ?ReadEngine@@YAHXZ &0007 " + GENGINE
            other_line = line("?Other@@YAXXZ", body="48895C2408") + \
                " !refs :0000 ?Other@@YAXXZ &0007 ?OtherData@@3HA"
            fake = write_fake_neverd(Path(scratch), [global_line, other_line])
            result = unreal_pat.generate_globals(root, fake, output, "x64", 65535, False)
            self.assertEqual(result["lines"], 1)
            self.assertEqual(result["covered"], 1)
            self.assertEqual(result["missing_globals"],
                             ["guobjectarray", "guobjectclusters", "gworld"])
            self.assertEqual(output.read_text(encoding="utf-8"), global_line + "\n")
            manifest = json.loads((Path(scratch) / "unreal-globals.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kind"], "unreal_globals_pat_sources")
            self.assertEqual(manifest["generated_lines"], 2)
            self.assertEqual(manifest["output_lines"], 1)
            self.assertEqual(manifest["covered_globals"], ["gengine"])
            self.assertEqual(manifest["covered_names"]["gengine"], [GENGINE])
            self.assertEqual(len(manifest["inputs"]), 1)

    def test_generate_globals_keeps_local_accessor_references(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "Core.obj").write_bytes(coff_object([(GET_NAME_POOL, 1)]))
            output = Path(scratch) / "unreal-globals.pat"
            relation = "00000003:" + GET_NAME_POOL
            accessor_line = line(GET_NAME_POOL) + \
                " !refs :0000 " + GET_NAME_POOL + " %0007 " + relation
            fake = write_fake_neverd(Path(scratch), [accessor_line])
            result = unreal_pat.generate_globals(root, fake, output, "x64", 65535, False)
            self.assertEqual(result["lines"], 1)
            self.assertEqual(result["covered"], 0)
            self.assertEqual(result["covered_internal_accessors"], 1)
            self.assertEqual(output.read_text(encoding="utf-8"), accessor_line + "\n")
            manifest = json.loads((Path(scratch) / "unreal-globals.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["local_data_anchors"], [GET_NAME_POOL])
            self.assertEqual(manifest["covered_internal_data"],
                             {"fname_name_pool": ["GetNamePool"]})

    def test_generate_module_uses_every_object_and_writes_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "GameplayStatics.obj").write_bytes(coff_object([PROJECT]))
            (root / "Unrelated.obj").write_bytes(coff_object(["?Unrelated@@YAXXZ"]))
            output = Path(scratch) / "unreal-module.pat"
            lines = [line(PROJECT), line("?Unrelated@@YAXXZ", body="48895C2408")]
            fake = write_fake_neverd(Path(scratch), lines)
            result = unreal_pat.generate_module(root, fake, output, "x64", 0, compact=True)
            self.assertEqual(result["inputs"], 2)
            self.assertEqual(result["lines"], 2)
            self.assertEqual(output.read_text(encoding="utf-8"), "\n".join(lines) + "\n")
            manifest = json.loads((Path(scratch) / "unreal-module.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kind"], "unreal_module_pat_sources")
            self.assertEqual(manifest["compact"], True)
            self.assertEqual(manifest["tail"], 0)
            self.assertEqual(manifest["candidate_files"], 2)
            self.assertEqual(manifest["generated_lines"], 2)
            self.assertEqual(manifest["output_lines"], 2)
            self.assertEqual([row["path"] for row in manifest["inputs"]],
                             ["GameplayStatics.obj", "Unrelated.obj"])
            self.assertNotIn("root", manifest)

    def test_generate_module_compact_drops_unrepresentable_whitespace_lines(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "objects"
            root.mkdir()
            (root / "GameplayStatics.obj").write_bytes(coff_object([PROJECT]))
            output = Path(scratch) / "unreal-module.pat"
            good = line(PROJECT)
            corrupt = line("?Whitespace@@YAXXZ", body="48895C2408") + " ABC"
            fake = write_fake_neverd(Path(scratch), [good, corrupt])
            result = unreal_pat.generate_module(root, fake, output, "x64", 0, compact=True)
            self.assertEqual(result["lines"], 1)
            self.assertEqual(output.read_text(encoding="utf-8"), good + "\n")
            manifest = json.loads((Path(scratch) / "unreal-module.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["generated_lines"], 2)
            self.assertEqual(manifest["representable_lines"], 1)
            self.assertEqual(manifest["dropped_unrepresentable_lines"], 1)

    def test_merge_modules_drops_cross_pack_byte_conflicts(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            shared_a = line("?VersionA@@YAXXZ")
            shared_b = line("?VersionB@@YAXXZ")
            unique_a = line("?OnlyA@@YAXXZ", body="48895C2408")
            unique_b = line("?OnlyB@@YAXXZ", body="4889742408")
            first = root / "ue5.8-module.pat"
            second = root / "ue5.9-module.pat"
            first.write_text(shared_a + "\n" + unique_a + "\n", encoding="utf-8")
            second.write_text(shared_b + "\n" + unique_b + "\n", encoding="utf-8")
            fake = write_fake_neverd(root, [])
            output = root / "unreal-modules-merged.pat"
            result = unreal_pat.merge_modules([first, second], fake, output)
            self.assertEqual(result["inputs"], 2)
            self.assertEqual(result["lines"], 2)
            self.assertEqual(output.read_text(encoding="utf-8"), unique_a + "\n" + unique_b + "\n")
            manifest = json.loads((root / "unreal-modules-merged.sources.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kind"], "unreal_module_pat_merge")
            self.assertEqual(manifest["generated_lines"], 4)
            self.assertEqual(manifest["output_lines"], 2)
            self.assertEqual([row["lines"] for row in manifest["inputs"]], [2, 2])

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
