"""Address changes are claims about exact named edges, not wildcard bytes."""

import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_mapped_kernel import build, project
from build_vmlinux import ImageCheck, Section, Source, arm64_code_ranges, load


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


NOP, RET = 0xd503201f, 0xd65f03c0
# A forward BL to offset 64 becomes a BL to offset 120. The final B
# goes backwards to offset 0 from both positions of the caller.
SOURCE = words(NOP, NOP, 0x94000006, NOP, NOP, 0x17fffff3)
TARGET = words(NOP, NOP, 0x9400000c, NOP, NOP, 0x17ffffeb)


def donor(body=SOURCE, identity="a"):
    section = Section(".text", 0x1000, bytes(32) + body + bytes(64 - 32 - len(body)) + bytes(32))
    section.code_ranges = ((0, len(section.data)),)
    return Source("donor", "arm/64", {1: section},
                  {(1, 0, 16): {"back"}, (1, 32, len(body)): {"caller"},
                   (1, 64, 16): {"forward"}}, (0, 0), {"vmlinux_sha256": identity * 64})


def target(body=TARGET):
    data = bytes(64) + body + bytes(160 - 64 - len(body))
    return ImageCheck(data, {0: {"back"}, 64: {"caller"}, 88: {"next"},
                             120: {"forward"}}, {})


def linked(image, *sources):
    rows, sites = project(image, sources, verify_branches=True)
    return sites.get(64)


def record(pc, patch, replacement, cap=8, length=4):
    return struct.pack("<iiHBB", patch - pc, replacement - pc - 4, cap, length, length)


def with_tail():
    image, source = target(), donor()
    image.names[96] = image.names.pop(88)
    # Two distinct records point from the caller to the following eight bytes.
    image.data += record(160, 64, 88) + record(172, 80, 92, 9)
    source.alternatives = (0x2000, record(0x2000, 0x1020, 0x1038) +
                           record(0x200c, 0x1030, 0x103c, 9))
    return image, source


def extended(image, *sources, aliases=False, bounds=None):
    return project(image, sources, verify_branches=True, verify_callee_aliases=aliases,
                   alternatives=bounds)[1].get(64)


class ExtendedEvidenceTests(unittest.TestCase):
    def test_proved_tail_is_not_part_of_the_pattern(self):
        image, source = with_tail()
        self.assertIsNone(linked(image, source))
        rows, sites = project(image, [source], verify_branches=True, alternatives=(160, 184))
        self.assertIn(f"{TARGET.hex().upper()} 00 0000 0018 :0000 caller", rows)
        self.assertEqual(sites[64]["donor_size"], 24)
        tail = sites[64]["branch_proof"]["alternatives"]
        self.assertEqual(tail["end"], "0x60")
        self.assertEqual(tail["records"], [[0, 24, 8, 4], [16, 28, 9, 4]])

    def test_no_partial_or_unpaired_storage(self):
        for bad in ("gap", "other_record", "bytes", "source", "crossing", "changed",
                    "callback", "overlap", "duplicate", "mixed"):
            image, source = with_tail()
            if bad == "source":
                source.alternatives = None
            elif bad == "bytes":
                image.data = image.data[:88] + words(NOP) + image.data[92:]
            elif bad == "mixed":
                source.sections[1].code_ranges = ((0, 56), (64, 96))
            elif bad == "gap":
                image.data = image.data[:-12]
            elif bad == "callback":
                image.data = image.data[:-1] + bytes(1)
            elif bad == "other_record":
                image.data = image.data[:-12] + record(172, 80, 92, 10)
            elif bad == "duplicate":
                image.data += record(184, 64, 88)
            else:
                # Malformed coverage on both sides must still fail.
                patch = {"crossing": 24, "changed": 8, "overlap": 0}[bad]
                image.data = image.data[:-12] + record(172, 64 + patch, 92, 9)
                source.alternatives = (0x2000, source.alternatives[1][:12] +
                                       record(0x200c, 0x1020 + patch, 0x103c, 9))
            with self.subTest(bad=bad):
                self.assertIsNone(extended(image, source, bounds=(160, len(image.data))))

    def test_bad_raw_table_bounds_and_records_are_rejected(self):
        image, source = with_tail()
        for invalid in ((-4, 20), (160, 160), (160, 183), (164, 188), (158, 182)):
            with self.subTest(bounds=invalid), self.assertRaises(ValueError):
                extended(image, source, bounds=invalid)
        image.data = image.data[:-12] + record(172, 80, 188)
        with self.assertRaises(ValueError):
            extended(image, source, bounds=(160, 184))

    def test_alias_group_has_one_literal_extent_and_all_names(self):
        image, source = target(), donor()
        image.names[120].add("alias")
        source.functions[1, 64, 16].add("alias")
        self.assertIsNone(linked(image, source))
        site = extended(image, source, aliases=True)
        edge = site["branch_proof"]["edges"][0]
        self.assertEqual([edge["callee"], *edge["callee_aliases"]], ["alias", "forward"])
        self.assertEqual(edge["callee_size"], 16)
        self.assertEqual(edge["callee_sha256"], hashlib.sha256(bytes(16)).hexdigest())
        self.assertEqual(set(site["sources"]), {"caller"})
        source.functions[1, 64, 0] = {"marker"}
        image.names[120].add("marker")
        self.assertEqual(extended(image, source, aliases=True), site)

    def test_alias_subset_collision_changed_bytes_and_other_lengths_veto(self):
        for bad in ("partial", "unexplained", "repeat", "length", "interior", "donor",
                    "target", "caller", "short"):
            image, source = target(), donor()
            image.names[120].add("alias")
            source.functions[1, 64, 16].add("alias")
            if bad == "partial":
                image.names[120].remove("forward")
            elif bad == "unexplained":
                image.names[120].add("other")
            elif bad == "repeat":
                image.names[152] = {"alias"}
            elif bad == "length":
                source.functions[1, 64, 20] = {"conflicting"}
            elif bad == "interior":
                image.names[128] = {"inner"}
            elif bad == "donor":
                source.functions[1, 80, 16] = {"alias"}
            elif bad == "target":
                image.data = image.data[:132] + words(NOP) + image.data[136:]
            elif bad == "caller":
                image.names[64].add("other")
                source.functions[1, 32, 24].add("other")
            elif bad == "short":
                source.functions[1, 64, 12] = source.functions.pop((1, 64, 16))
            with self.subTest(bad=bad):
                self.assertIsNone(extended(image, source, aliases=True))

    def test_both_witnesses_must_come_from_one_donor(self):
        image, source = with_tail()
        image.names[120].add("alias")
        source.functions[1, 64, 16].add("alias")
        other = donor(identity="b")
        other.functions[1, 64, 16].add("alias")
        self.assertIsNone(extended(image, source, bounds=(160, 184)))
        self.assertIsNone(extended(image, source, aliases=True))
        options = {"aliases": True, "bounds": (160, 184)}
        site = extended(image, source, other, **options)
        self.assertEqual(site["sources"], {"caller": "a" * 64})
        self.assertEqual(extended(image, other, source, **options), site)
        # The good alias group is now in one donor and the good table
        # in another: combining them would invent a witness.
        source.functions[1, 64, 16].remove("alias")
        self.assertIsNone(extended(image, source, other, **options))

    def test_other_extent_or_duplicate_vetoes_even_a_proved_tail(self):
        image, source = with_tail()
        self.assertIsNone(extended(image, source, donor(SOURCE[:20], "b"), bounds=(160, 184)))
        image.data += b"!" + TARGET
        self.assertIsNone(extended(image, source, bounds=(160, 184)))

    def test_extra_evidence_requires_opt_in(self):
        for kwargs in ({"alternatives": (160, 184)}, {"verify_callee_aliases": True}):
            with self.assertRaisesRegex(ValueError, "verify-branches"):
                project(target(), [donor()], **kwargs)


class DirectBranchTests(unittest.TestCase):
    def test_opt_in_emits_every_target_byte_and_records_both_directions(self):
        self.assertNotIn(64, project(target(), [donor()])[1])
        rows, sites = project(target(), [donor()], verify_branches=True)
        self.assertIn(f"{TARGET.hex().upper()} 00 0000 0018 :0000 caller", rows)
        site = sites[64]
        self.assertEqual(site["body_sha256"], hashlib.sha256(TARGET).hexdigest())
        proof = site["branch_proof"]
        self.assertEqual(proof["donor_body_sha256"], hashlib.sha256(SOURCE).hexdigest())
        self.assertEqual(proof["changed_words"], 2)
        self.assertEqual([(e["offset"], e["callee"], e["image_offset"]) for e in proof["edges"]],
                         [(8, "forward", "0x78"), (20, "back", "0x0")])

    def test_receipt_and_site_proof_describe_only_replayed_target_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image, offsets, dest = root / "Image", root / "map", root / "profile"
            image.write_bytes(bytes(56) + b"ARM\x64" + bytes(4) + target().data[64:])
            offsets.write_text("0 T _text\n40 T caller\n58 t next\n78 T forward\n")
            source = donor()
            source.functions[1, 0, 16] = {"_text"}
            match = {"addr": "0x40", "name": "caller", "func_len": 24,
                     "auto_name": "caller", "name_evidence": "image_symbol"}
            with patch("build_mapped_kernel.load", return_value=source) as load_donor, \
                    patch("build_mapped_kernel.subprocess.check_output", return_value=json.dumps([match])):
                receipt = build(image, offsets, ["unstripped"], "neverd", dest, verify_branches=True)
                load_donor.assert_called_once_with("donor", "unstripped", None, arm64_code=True)
            self.assertEqual(receipt["branch_check"],
                             {"sites": 1, "matched_addresses": 1, "automatic": 1})
            self.assertEqual(receipt, json.loads((dest / "receipt.json").read_bytes()))
            site = json.loads((dest / "sites.jsonl").read_bytes())
            self.assertEqual((site["offset"], site["branch_proof"]["changed_words"]), ("0x40", 2))
            self.assertTrue((dest / receipt["file"]).read_text().startswith(TARGET.hex().upper()))

    def test_different_opcode_nonbranch_internal_or_wrong_destination(self):
        for i, word in [(2, 0x1400000c), (2, 0x9400000d), (2, 0x94000001),
                        (2, 0x54000000), (3, RET), (5, 0x17ffffea)]:
            with self.subTest(i=i, word=word):
                body = bytearray(TARGET)
                struct.pack_into("<I", body, i * 4, word)
                self.assertIsNone(linked(target(body), donor()))

    def test_unchanged_external_calls_also_need_the_right_callee(self):
        # The caller moved. Keeping its old displacement now reaches a
        # different label, despite the other branch being fully supported.
        body = TARGET[:8] + SOURCE[8:12] + TARGET[12:]
        image = target(body)
        image.names[96] = {"other"}
        self.assertIsNone(linked(image, donor()))

    def test_code_extent_requires_one_complete_mapping_range(self):
        marks = {4: True, 8: True, 16: False, 20: True, 32: False, 40: True}
        section = Section(".text", 0, bytes(48), tuple(arm64_code_ranges(marks, 48)))
        self.assertEqual(section.code_ranges, ((4, 16), (20, 32), (40, 48)))
        for start in range(48):
            for end in range(start + 1, 49):
                expected = any(a <= start and end <= b for a, b in section.code_ranges)
                self.assertEqual(section.is_code(start, end - start), expected, (start, end))

    def test_no_unknown_data_or_ambiguous_labels(self):
        for ranges in ((), ((0, 40), (44, 96)), ((0, 64),)):
            source = donor()
            source.sections[1].code_ranges = ranges
            self.assertIsNone(linked(target(), source))
        for name in ("caller", "back", "forward"):
            image = target()
            image.names[116] = {name}
            self.assertIsNone(linked(image, donor()))
            src = donor()
            src.functions[1, 80, 16] = {name}
            self.assertIsNone(linked(target(), src))
        src = donor()
        src.cfi = (0x1040, 0x1050)
        self.assertIsNone(linked(target(), src))

    def test_no_prefixes_crossings_missing_bounds_or_unproved_copies(self):
        for end in (84, 92, None):
            image = target()
            del image.names[88]
            if end is not None:
                image.names[end] = {"next"}
            self.assertIsNone(linked(image, donor()))
        image = target()
        image.data += b"!" + TARGET
        self.assertIsNone(linked(image, donor()))
        # A different eligible extent fits a prefix, but cannot authorize
        # choosing the longer form. Exact support takes priority.
        short = donor(SOURCE[:-4], "b")
        self.assertIsNone(linked(target(), donor(), short))
        literal = donor(TARGET, "c")
        self.assertEqual(linked(target(), donor(), literal), project(target(), [literal])[1][64])

    def test_internal_edges_cannot_move_or_supply_independent_support(self):
        # A local B within the body must remain byte-identical.
        same = words(0x14000001)
        self.assertIsNotNone(linked(target(same + TARGET[4:]), donor(same + SOURCE[4:])))
        self.assertIsNone(linked(target(words(0x14000002) + TARGET[4:]),
                                 donor(same + SOURCE[4:])))
        # Just twelve unchanged bytes; the new edge is not itself evidence.
        image = target(TARGET[:16])
        image.names[80] = {"limit"}
        self.assertIsNone(linked(image, donor(SOURCE[:16])))

    def test_equally_named_destinations_must_be_unambiguous(self):
        image = target()
        image.names[120].add("alias")
        self.assertIsNone(linked(image, donor()))
        source = donor()
        source.functions[1, 64, 16].add("alias")
        self.assertIsNone(linked(target(), source))
        source = donor()
        source.functions[1, 64, 20] = {"other"}
        self.assertIsNone(linked(target(), source))

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld") and
                         importlib.util.find_spec("elftools"), "needs clang, LLD and pyelftools")
    def test_linked_mapping_symbols_exclude_literal_pools(self):
        asm = """
.text
.globl entry
.type entry,@function
entry:
    nop
    nop
    .word 0x94000006
    nop
    ret
.size entry,.-entry
"""
        with tempfile.TemporaryDirectory() as tmp:
            obj, elf = Path(tmp) / "probe.o", Path(tmp) / "probe"
            subprocess.run(["clang", "-target", "aarch64-linux-gnu", "-c", "-x",
                            "assembler", "-o", obj, "-"], input=asm, check=True, text=True)
            subprocess.run(["ld.lld", "-e", "entry", "-o", elf, obj], check=True)
            ordinary = load("test", elf, None)
            checked = load("test", elf, None, arm64_code=True)
            idx = next(i for i, s in checked.sections.items() if s.name == ".text")
            self.assertEqual(checked.sections[idx].code_ranges, ((0, 8), (12, 20)))
            self.assertFalse(ordinary.sections[idx].code_ranges)
            self.assertEqual(ordinary.metadata, checked.metadata)
            self.assertEqual(ordinary.functions, checked.functions)

    def test_donor_order_is_no_tiebreaker(self):
        a, b = donor(), donor(identity="b")
        self.assertEqual(linked(target(), a, b), linked(target(), b, a))
        self.assertEqual(linked(target(), a, b)["sources"], {"caller": "a" * 64})


if __name__ == "__main__":
    unittest.main()
