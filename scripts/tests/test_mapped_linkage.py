"""Opt-in linkage evidence must not change previous projection modes."""

import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_mapped_kernel import project
from build_vmlinux import Section, load, sha
from mapped_exports import read_versions
from mapped_references import ReferenceIndex
from test_mapped_references import BASE, BTI, DATA, NOP, fixture, low, page, words


VERSION = 0x92731a42
VERSIONS = {"item": (VERSION, "EXPORT_SYMBOL", "")}
STACK = 0xf85f83a7  # LDUR X7, [X29, #-8]


def export_fixture(gap=STACK, repeated=True):
    def code(delta, offset):
        pair = [page(delta), low(offset // 8, 0xf9400108)]
        return pair + [NOP] + ([pair[0], gap, pair[1]] if repeated else [])

    image, source, labels = fixture(code(1, 0x100), code(2, 0x200), bytes(8))
    table, crc, strings = 0x3000, 0x3100, 0x3200
    sections, objects = source.objects
    for i, name, a, body in [(3, "__ksymtab", table, words(0, 0, 0)),
                             (4, "__kcrctab", crc, words(VERSION)),
                             (5, "__ksymtab_strings", strings, b"item\0\0")]:
        sections[i] = Section(name, BASE + a, body)
        if i != 5:
            for delta, prefix in ((0, "__start_"), (len(body), "__stop_")):
                objects.append((i, delta, 0, prefix + name))
                labels[a + delta] = {prefix + name}
    for i, delta, name in [(3, 0, "__ksymtab_item"), (5, 0, "__kstrtab_item"),
                           (5, 5, "__kstrtabns_item")]:
        objects.append((i, delta, 0, name))
        labels.setdefault(sections[i].address - BASE + delta, set()).add(name)

    def offsets(addr):
        return struct.pack("<iii", addr - table, strings - table - 4, strings + 5 - table - 8)

    sections[3].data = offsets(0x1100)
    image.data = (image.data.ljust(table, b"\0") + offsets(0x2200)).ljust(crc, b"\0")
    image.data = (image.data + words(VERSION)).ljust(strings, b"\0") + b"item\0\0"
    return image, source, labels


def get(image, source, labels, *, versions=VERSIONS, markers=False):
    refs = ReferenceIndex.from_image(image, BASE, labels, versions=versions)
    refs.verify_cfi_markers = markers
    return project(image, [source], verify_branches=True, references=refs)[1].get(0)


class LinkageTests(unittest.TestCase):
    def test_only_two_complete_checks_can_prove_an_exported_address(self):
        image, source, labels = export_fixture()
        self.assertIsNone(get(image, source, labels, versions=None))
        site = get(image, source, labels)
        refs = site["branch_proof"]["references"]
        self.assertEqual([r["export"] for r in refs], ["item", "item"])
        self.assertTrue(all(r["version"] == hex(VERSION) for r in refs))
        self.assertFalse(any("object" in r for r in refs))
        self.assertIsNone(get(*export_fixture(repeated=False)))
        self.assertIsNotNone(get(*export_fixture(0xf94007e7)))  # LDR X7, [SP, #8]

    def test_stack_load_cannot_use_the_page_or_change_register_state(self):
        for gap in (0xf94007e8, 0xf85f83a8, 0xf85f8107, 0xf85f8fa7,
                    0xf9400107, 0xf90007e7, 0xd65f03c0):
            with self.subTest(gap=hex(gap)):
                self.assertIsNone(get(*export_fixture(gap)))

    def test_not_a_substitute_for_symbol_or_version_identity(self):
        for issue in ("name", "target_crc", "donor_crc", "value", "name_address",
                      "namespace", "interior", "alias", "table_count", "renamed_end",
                      "bad_donor_size", "donor_label", "duplicate", "marker_only"):
            image, source, labels = export_fixture()
            raw = bytearray(image.data)
            if issue == "donor_crc":
                source.objects[0][4].data = words(0)
            elif issue == "alias":
                labels[0x2200].add("alias")
            elif issue == "interior":
                labels[0x2204] = {"other"}
            elif issue == "table_count":
                labels[0x3108] = labels.pop(0x3104)
            elif issue == "renamed_end":
                labels[0x2208] = {"changed"}
            elif issue == "bad_donor_size":
                source.objects[1][0] = (2, 0, 4, "item")
            elif issue == "donor_label":
                source.objects[1].remove((3, 0, 0, "__ksymtab_item"))
            elif issue == "duplicate":
                labels[0x3201] = {"__kstrtab_item"}
            elif issue == "marker_only":
                source.objects[1][0] = (2, 0, 0, "item")
            else:
                raw[{"value": 0x3000, "name_address": 0x3004, "namespace": 0x3008,
                     "name": 0x3200, "target_crc": 0x3100}[issue]] ^= 1
            image.data = bytes(raw)
            self.assertIsNone(get(image, source, labels), issue)

    def test_no_crc_class_namespace_or_width_fallback(self):
        for row in ((VERSION + 1, "EXPORT_SYMBOL", ""), (VERSION, "EXPORT_SYMBOL_GPL", ""),
                    (VERSION, "EXPORT_SYMBOL", "scope")):
            self.assertIsNone(get(*export_fixture(), versions={"item": row}))
        image, source, labels = export_fixture()
        for index, address in ((ReferenceIndex.from_image(image, BASE, labels, versions=VERSIONS),
                                0x2200),
                               (ReferenceIndex.from_source(source, versions=VERSIONS), BASE + 0x1100)):
            self.assertNotIn(address, index.objects)
            self.assertIsNone(index.links(address, struct.pack("<Q", address + index.bias)))
            for width in (0, 1, 2, 4):
                self.assertIsNone(index.locate(address, width))
            self.assertIsNone(index.locate(address + 1, 8))

    def test_no_general_stack_gap_or_changed_spill(self):
        image, source, labels = export_fixture()
        image.data = image.data[:16] + words(0xf94007e7) + image.data[20:]
        self.assertIsNone(get(image, source, labels))
        args = fixture([page(1), STACK, low(0x100)], [page(2), STACK, low(0x200)])
        self.assertIsNone(get(*args))
        args = export_fixture()
        args[0].data += b"x" + args[0].data[:40]
        self.assertIsNone(get(*args))

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld") and
                         importlib.util.find_spec("elftools"), "needs clang, LLD and pyelftools")
    def test_actual_elf_requires_hidden_local_function_marker(self):
        marker = "__typeid__ZTSFvvE_global_addr"
        asm = """
.text
.globl entry
.type entry,@function
entry:
    nop
    ret
.size entry,.-entry
"""
        for i, (extra, size) in enumerate(((".hidden", 1), (".local", 1), (".hidden", 4))):
            name = marker.replace("vv", "v" + "vil"[i])
            asm += f"""
{extra} {name}
.type {name},@function
{name}:
    nop
.size {name},{size}
"""
        with tempfile.TemporaryDirectory() as tmp:
            obj, elf = Path(tmp) / "test.o", Path(tmp) / "test"
            subprocess.run(["clang", "-target", "aarch64-linux-gnu", "-x", "assembler",
                            "-c", "-o", obj, "-"], input=asm, text=True, check=True)
            subprocess.run(["ld.lld", "-e", "entry", "-o", elf, obj], check=True)
            ordinary = load("t", elf, None, arm64_code=True)
            checked = load("t", elf, None, arm64_code=True, arm64_objects=True)
            self.assertEqual(ordinary.functions, checked.functions)
            self.assertFalse(ordinary.type_markers)
            self.assertEqual([n for _, _, n in checked.type_markers], [marker])

    def test_version_input_is_explicit_and_unique(self):
        row = f"{VERSION:#x}\titem\tvmlinux\tEXPORT_SYMBOL\t\n"
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / "Module.symvers"
            file.write_text(row)
            self.assertEqual(read_versions(file), (VERSIONS, sha(row.encode())))
            for bad in ("", row * 2, row.replace("vmlinux", "module"),
                        row.replace(hex(VERSION), "0x00000000"), row.strip() + " bad"):
                file.write_text(bad)
                with self.assertRaises(ValueError):
                    read_versions(file)

    def test_hidden_type_metadata_never_supplies_a_function_or_alias(self):
        def stub(a):
            return words(BTI, 0x14000000 | (-(a + 4) // 4 & 0x3ffffff))

        image, source, _ = fixture([page(1), low(0x100)], [page(2), low(0x200)])
        source.cfi = BASE + 0x10f0, BASE + 0x1108
        source.objects = {}, []
        source.sections[2] = Section(".extra", BASE + 0x1100, stub(0x1100) + DATA,
                                     ((0, 8),))
        marker = "__typeid__ZTSFvvE_global_addr"
        source.functions[2, 0, 16] = {"caller.cfi_jt"}
        source.functions[2, 0, 1] = {marker}
        source.functions[2, 8, 0] = {"after"}
        image.names.update({0x21f0: {"__cfi_jt_start"}, 0x2200: {"caller.cfi_jt"},
                            0x2208: {"__cfi_jt_end"}})
        image.data = image.data[:0x2200] + stub(0x2200) + DATA
        self.assertIsNone(get(image, source, {}, versions=None, markers=True))
        source.type_markers = {(2, 0, marker)}
        self.assertIsNone(get(image, source, {}, versions=None))
        result = get(image, source, {}, versions=None, markers=True)
        ref, = result["branch_proof"]["references"]
        self.assertEqual((ref["slot"], ref["callee"], ref["donor_marker"]),
                         ("caller.cfi_jt", "caller", marker))
        self.assertEqual(set(result["sources"]), {"caller"})
        image.names[0x2200].add(marker)
        self.assertIsNone(get(image, source, {}, versions=None, markers=True))
        image.names[0x2200].remove(marker)
        source.functions[2, 0, 1].add("another")
        self.assertIsNone(get(image, source, {}, versions=None, markers=True))


if __name__ == "__main__":
    unittest.main()
