"""Local arm64 projections must prove effective addresses, not mask immediates."""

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
from build_vmlinux import ImageCheck, Section, Source, load, sha
from mapped_references import ReferenceIndex, read_reference_map


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


NOP = 0xd503201f
BTI = 0xd503245f
RET = 0xd65f03c0
BASE = 0x100000
DATA = b"example\0"


def page(delta, reg=8):
    return 0x90000000 | (delta & 3) << 29 | (delta >> 2 & 0x7ffff) << 5 | reg


def low(imm, op=0x91000108):
    return op | imm << 10


def fixture(left=None, right=None, payload=DATA):
    left = left or [page(1), low(0x104)]
    right = right or [page(2), low(0x204)]
    src, dst = [words(*pair, NOP, NOP, NOP, RET) for pair in (left, right)]
    text = Section(".text", BASE, src, ((0, len(src)),))
    section = Section(".data", BASE + 0x1100, payload + DATA)
    objects = ({2: section}, [(2, 0, len(payload), "item"), (2, len(payload), 8, "end")])
    source = Source("d", "arm/64", {1: text}, {(1, 0, len(src)): {"caller"}},
                    (0, 0), {"vmlinux_sha256": "b" * 64}, objects=objects)
    data = dst.ljust(0x2200, b"\0") + payload + DATA
    image = ImageCheck(data, {0: {"caller"}, len(dst): {"next"}}, {})
    labels = {0x2200: {"item"}, 0x2200 + len(payload): {"end"}}
    return image, source, labels


def site(image, source, labels):
    refs = ReferenceIndex.from_image(image, BASE, labels)
    return project(image, [source], verify_branches=True, references=refs)[1].get(0)


class ReferenceTests(unittest.TestCase):
    def test_full_object_and_literal_pattern(self):
        image, source, labels = fixture()
        refs = ReferenceIndex.from_image(image, BASE, labels)
        self.assertFalse(project(image, [source], verify_branches=True)[1])
        with self.assertRaisesRegex(ValueError, "requires --verify-branches"):
            project(image, [source], references=refs)
        rows, sites = project(image, [source], verify_branches=True, references=refs)
        self.assertIn(image.data[:24].hex().upper(), rows[0])
        proof = sites[0]["branch_proof"]
        self.assertEqual(proof["changed_words"], 2)
        self.assertEqual(proof["edges"], [])
        ref, = proof["references"]
        self.assertEqual((ref["object"], ref["size"], ref["field"]), ("item", 8, 4))
        self.assertEqual(ref["sha256"], sha(DATA))
        self.assertEqual((ref["donor_va"], ref["image_offset"]), ("0x101104", "0x2204"))

    def test_no_guessed_identity_or_extent(self):
        for bad in ("name", "alias", "repeat", "inside", "length", "data", "donor_alias",
                    "donor_code", "copy", "other_field", "no_objects"):
            image, source, labels = fixture()
            if bad == "name":
                labels[0x2200] = {"other"}
            elif bad == "alias":
                labels[0x2200].add("other")
            elif bad == "repeat":
                labels[0x2100] = {"item"}
            elif bad == "inside":
                labels[0x2206] = {"part"}
            elif bad == "length":
                labels[0x220c] = labels.pop(0x2208)
            elif bad == "data":
                image.data = image.data[:0x2200] + b"x" + image.data[0x2201:]
            elif bad == "donor_alias":
                source.objects[1].append((2, 0, 8, "alias"))
            elif bad == "donor_code":
                source.sections[1].code_ranges = ((4, 24),)
            elif bad == "copy":
                image.data += b"x" + image.data[:24]
            elif bad == "other_field":
                image.data = image.data[:4] + words(low(0x205)) + image.data[8:]
            else:
                source.objects = None
            self.assertIsNone(site(image, source, labels), bad)

    def test_reject_unrelated_words_registers_control_flow_and_opcodes(self):
        for start, finish in (([page(1)], [page(2)]),
                              ([page(1, 9), low(0x100)], [page(2, 9), low(0x200)]),
                              ([page(1), low(0x100)], [page(2), low(0x200) | 1]),
                              ([page(1), low(0x100)], [page(2), low(0x200) | 0x400000]),
                              ([page(1), low(0x100)], [page(2), low(0x200, 0x11000108)]),
                              ([page(1), RET, low(0x100)], [page(2), RET, low(0x200)]),
                              ([page(1), low(0x100), 0x17ffffff],
                               [page(2), low(0x200), 0x17ffffff]),
                              ([0x54000040, page(1), low(0x100)],
                               [0x54000040, page(2), low(0x200)])):
            self.assertIsNone(site(*fixture(start, finish)), (start, finish))

    def test_signed_page_scaled_load_and_interleaving(self):
        for op, shift in ((0x39400108, 0), (0x79400108, 1), (0xb9400108, 2), (0xf9400108, 3)):
            self.assertIsNotNone(site(*fixture([page(1), low(0x100 >> shift, op)],
                                               [page(2), low(0x200 >> shift, op)])))
        self.assertIsNone(site(*fixture([page(1), low(0x101, 0x39400108)],
                                        [page(2), low(0x201, 0x39000108)])))
        image, source, labels = fixture([page(-2), NOP, low(0x100)],
                                        [page(2), NOP, low(0x200)])
        source.sections[1].address += 0x3000
        self.assertIsNotNone(site(image, source, labels))

    def test_zeroes_and_named_addresses_explain_the_entire_record(self):
        left = struct.pack("<QQ", 0, BASE + 0x1110)
        right = struct.pack("<QQ", 0, BASE + 0x2210)
        image, source, labels = fixture(payload=left)
        source.objects[1].append((2, 24, 0, "limit"))
        labels[0x2218] = {"limit"}
        image.data = image.data[:0x2200] + right + DATA + b"x"
        proof = site(image, source, labels)["branch_proof"]
        self.assertEqual(proof["references"][0]["links"],
                         [{"offset": 8, "object": "end", "size": 8}])
        for changed in ((0, BASE + 0x2211), (1, BASE + 0x2210), (0, BASE + 0x2200),
                        (BASE + 0x2210, 0), (0, 0)):
            image.data = image.data[:0x2200] + struct.pack("<QQ", *changed) + DATA + b"x"
            self.assertIsNone(site(image, source, labels), changed)

    def test_jump_slot_identifies_an_address_not_an_elf_function_extent(self):
        def stub(a):
            return words(BTI, 0x14000000 | (-(a + 4) // 4 & 0x3ffffff))

        image, source, _ = fixture([page(1), low(0x100)], [page(2), low(0x200)])
        source.cfi = BASE + 0x10f0, BASE + 0x1108
        source.objects = {}, []
        source.sections[2] = Section(".text.extra", BASE + 0x1100, stub(0x1100) + DATA,
                                     ((0, 8),))
        source.functions[2, 0, 16] = {"stub"}
        source.functions[2, 8, 0] = {"after"}
        image.names.update({0x21f0: {"__cfi_jt_start"}, 0x2200: {"stub"},
                            0x2208: {"__cfi_jt_end"}})
        image.data = image.data[:0x2200] + stub(0x2200) + DATA
        proof = site(image, source, {})["branch_proof"]
        ref, = proof["references"]
        self.assertEqual((ref["slot"], ref["callee"]), ("stub", "caller"))
        self.assertNotIn("size", ref)
        original = image.data
        for body in (stub(0x2200 - 4), words(NOP) + stub(0x2200)[4:],
                     stub(0x2200)[:-1] + b"\x97"):
            image.data = original[:0x2200] + body + DATA
            self.assertIsNone(site(image, source, {}))
        image.data = original
        image.names[0x2200].add("alias")
        self.assertIsNone(site(image, source, {}))
        image.names[0x2200].remove("alias")
        source.sections[2].code_ranges = ((4, 8),)
        self.assertIsNone(site(image, source, {}))

    def test_mixed_branches_and_pairs_require_both_witnesses(self):
        image, source, labels = fixture([page(1), low(0x104), 0x9400003e],
                                        [page(2), low(0x204), 0x9400007e])
        source.sections[3] = Section(".other", BASE + 256, DATA * 2, ((0, 16),))
        source.functions[3, 0, 16] = {"destination"}
        image.names[512] = {"destination"}
        proof = site(image, source, labels)["branch_proof"]
        self.assertEqual(proof["changed_words"], 3)
        self.assertEqual([p for p, w in proof["changes"]], [0, 4, 8])
        self.assertEqual(proof["edges"][0]["image_offset"], "0x200")
        image.names[512] = {"other"}
        self.assertIsNone(site(image, source, labels))

    def test_interleaved_pairs_must_each_consume_their_own_page(self):
        old = [page(1), page(1, 9), low(0x100), low(0x101, 0x91000129)]
        new = [page(2), page(2, 9), low(0x200), low(0x201, 0x91000129)]
        proof = site(*fixture(old, new))["branch_proof"]
        self.assertEqual([(r["page"], r["low"]) for r in proof["references"]],
                         [(0, 8), (4, 12)])
        new[3] = low(0x202, 0x91000129)
        self.assertIsNone(site(*fixture(old, new)))

    def test_only_one_changed_half_is_still_a_complete_pair(self):
        image, source, labels = fixture([page(2), low(0x104)], [page(2), low(0x204)])
        source.objects[0][2].address += 4096
        self.assertEqual(site(image, source, labels)["branch_proof"]["changed_words"], 1)
        image, source, labels = fixture([page(1), low(0x204)], [page(2), low(0x204)])
        source.objects[0][2].address += 256
        self.assertEqual(site(image, source, labels)["branch_proof"]["changed_words"], 1)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld") and
                         importlib.util.find_spec("elftools"), "needs clang, LLD and pyelftools")
    def test_only_sized_file_backed_elf_objects_own_data(self):
        asm = """
.text
.globl entry
.type entry,@function
entry:
    nop
    nop
    nop
    ret
.size entry,.-entry
.data
.type item,@object
item:
    .asciz "example"
.size item,.-item
.globl marker
marker:
    .quad 0
.bss
.type zero,@object
zero:
    .zero 16
.size zero,.-zero
"""
        with tempfile.TemporaryDirectory() as tmp:
            obj, elf = Path(tmp) / "test.o", Path(tmp) / "test"
            subprocess.run(["clang", "-target", "aarch64-linux-gnu", "-x", "assembler",
                            "-c", "-o", obj, "-"], input=asm, text=True, check=True)
            subprocess.run(["ld.lld", "-e", "entry", "-o", elf, obj], check=True)
            ordinary = load("test", elf, None, arm64_code=True)
            checked = load("test", elf, None, arm64_code=True, arm64_objects=True)
            self.assertIsNone(ordinary.objects)
            self.assertEqual(ordinary.metadata, checked.metadata)
            self.assertEqual(ordinary.functions, checked.functions)
            index = ReferenceIndex.from_source(checked)
            start, = index.objects
            self.assertEqual(index.locate(start + 4, 4),
                             ({"object": "item", "size": 8, "field": 4}, DATA))
            self.assertIsNone(index.locate(start + 4, 8))
            self.assertIsNone(index.locate(start + 8, 0))
            self.assertNotIn("zero", index.data.values())

    def test_unexplained_data_and_overlapping_objects_are_not_proof(self):
        image, source, labels = fixture()
        larger = Section(".other", BASE + 0x10fc, DATA * 2)
        source.objects[0][3] = larger
        source.objects[1].append((3, 0, 16, "overlap"))
        self.assertIsNone(site(image, source, labels))
        old = [page(1), low(0x100), 0xd2800020]
        new = [page(2), low(0x200), 0xd2800040]
        self.assertIsNone(site(*fixture(old, new)))

    def test_zero_fill_does_not_distinguish_an_object_from_alignment(self):
        # 304 bytes plus 16 bytes of alignment and a 320-byte array are
        # indistinguishable in a map containing starts but no ELF sizes.
        self.assertIsNone(site(*fixture(payload=bytes(320))))
        image, source, labels = fixture(payload=bytes(8))
        self.assertIsNone(site(image, source, labels))
        index = ReferenceIndex.from_image(image, BASE, labels)
        self.assertIsNone(index.links(0x1100, struct.pack("<Q", BASE + 0x2200)))
        self.assertIsNone(ReferenceIndex.from_source(source).locate(BASE + 0x1100, 0))

    def test_reference_map_uses_linked_coordinates_and_real_banner(self):
        image = ImageCheck(bytes(100) + b"Linux version 5.10\0", {0: {"_text"}}, {})
        header = "100000 T _text\n"
        banner = "100064 R linux_banner\n"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data.map"
            path.write_text(header + banner)
            self.assertIsNotNone(read_reference_map(image, path))
            for bad in (banner, header, header + banner * 2, header + "100065 D linux_banner",
                        header + banner + "10008f D extra", header + banner + "100063 t wrong",
                        "100001 T _text\n" + banner):
                path.write_text(bad)
                with self.assertRaises(ValueError, msg=bad):
                    read_reference_map(image, path)


if __name__ == "__main__":
    unittest.main()
