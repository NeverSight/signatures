"""Executable ELF extents and NeverD candidates are different inventories."""

import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from build_linux_kernel import TARGETS, crc16, linked_pattern


class VmlinuxTests(unittest.TestCase):
    def test_linked_body(self):
        data = bytes(range(256)) * 2
        with self.assertRaises(ValueError):
            linked_pattern(data[:15], ["tiny"])
        self.assertEqual(linked_pattern(data[:16], ["short"]),
                         data[:16].hex().upper() + " 00 0000 0010 :0000 short")
        self.assertEqual(linked_pattern(data[:32], ["exact"]),
                         data[:32].hex().upper() + " 00 0000 0020 :0000 exact")
        self.assertEqual(linked_pattern(data, ["long"]),
                         f"{data[:32].hex().upper()} FF {crc16(data[32:287]):04X} "
                         f"0200 :0000 long {data[287:].hex().upper()}")

    def test_shared_prologue_is_not_decided_by_crc_alone(self):
        from build_vmlinux import vmlinux_pattern
        lead = bytes(range(32))
        a = lead + b"123456789"
        b = lead + b"123456" + bytes.fromhex("8ffb00")
        self.assertEqual(linked_pattern(a, ["f"]), linked_pattern(b, ["f"]))
        self.assertNotEqual(vmlinux_pattern(a, ["f"], {lead}, set()),
                            vmlinux_pattern(b, ["f"], {lead}, set()))
        self.assertEqual(vmlinux_pattern(a, ["f"], set(), set()), linked_pattern(a, ["f"]))

    def test_collisions(self):
        from build_vmlinux import conflicting_patterns
        short = bytes(range(16))
        medium = bytes(range(32))
        body = medium + b"123456789"
        # Different suffix, same FLIRT CRC. Checking SHA-256 alone misses it.
        clash = medium + b"123456" + bytes.fromhex("8ffb00")
        self.assertEqual(crc16(clash[32:]), crc16(body[32:]))
        long = medium + bytes(range(255)) + b"a"
        code = body + clash + long + long[:-1] + b"b"
        valid = {(0, len(body)), (2 * len(body), len(long))}
        self.assertEqual(conflicting_patterns([short, medium, body, long], [(code, valid)]),
                         ({short, medium}, {body}))
        self.assertEqual(conflicting_patterns([long], [(b"x" + long, set())]), ({long}, set()))
        self.assertEqual(conflicting_patterns([short], [(short, {(0, 16)})]), (set(), set()))

    def test_promote_crc_only_collision(self):
        from build_vmlinux import conflicting_patterns, vmlinux_pattern
        # The same literal tail and CRC can still hide a different 255-byte window.
        lead = bytes(range(32))
        tail = b"Z" * 37
        first = lead + b"123456789" + b"." * 246 + tail
        other = lead + b"123456" + bytes.fromhex("8ffb00") + b"." * 246 + tail
        self.assertEqual(linked_pattern(first, ["f"]), linked_pattern(other, ["f"]))
        rejected, promote = conflicting_patterns([first], [(first + other, {(0, len(first))})])
        self.assertFalse(rejected)
        self.assertEqual(promote, {first})
        self.assertEqual(vmlinux_pattern(first, ["f"], set(), promote),
                         linked_pattern(first, ["f"], literal=True))
        # Literal promotion cannot rescue the same bytes at a non-function offset.
        rejected, _ = conflicting_patterns([first], [(other + first, set())])
        self.assertEqual(rejected, {first})

    def test_raw_image_note_is_checked_at_its_linked_address(self):
        from build_vmlinux import BuildNote, Section, check_image
        head = bytes(56) + b"ARM\x64" + bytes(4)
        note = BuildNote("01020304", 0x1040, b"GNU-note-fixture")
        sections = {1: Section(".head.text", 0x1000, head)}
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "Image"
            image.write_bytes(head + note.data)
            check_image(image, "arm/64", sections, note)
            image.write_bytes(head + b"!" + note.data)
            with self.assertRaisesRegex(ValueError, "build ID mismatch"):
                check_image(image, "arm/64", sections, note)

    def test_published_packs(self):
        for target in TARGETS.values():
            root = SCRIPTS.parent / "linux-kernel" / target
            data = json.loads((root / "vmlinux.sources.json").read_text())
            self.assertEqual(data["target"], target)
            self.assertEqual(data["rbtree_sha256"],
                             hashlib.sha256((root / "rbtree.pat").read_bytes()).hexdigest())
            files = set()
            count = 0
            for label, source in data["sources"].items():
                with self.subTest(target=target, label=label):
                    self.assertRegex(source["vmlinux_sha256"], "^[0-9a-f]{64}$")
                    self.assertGreaterEqual(source["function_symbols"], source["extents"])
                    self.assertEqual(sum(source["status"].values()), source["extents"])
                    if "file" not in source:
                        self.assertNotIn("emitted", source["status"])
                        continue
                    self.assertEqual(source["file"], f"vmlinux-{label}.pat")
                    files.add(source["file"])
                    blob = (root / source["file"]).read_bytes()
                    self.assertEqual(len(blob), source["bytes"])
                    self.assertEqual(hashlib.sha256(blob).hexdigest(), source["sha256"])
                    self.assertTrue(blob.endswith(b"---\n"))
                    rows = blob.count(b"\n") - 1
                    self.assertEqual(rows, source["status"]["emitted"])
                    count += rows
            self.assertGreater(count, 0)
            self.assertEqual(count, data["patterns"])
            self.assertEqual(files, {p.name for p in root.glob("vmlinux-*.pat")})

    def test_agreement(self):
        from build_vmlinux import collect_names
        body = bytes(range(20))
        names = {}
        collect_names(names, body, {"alias", "actual"})
        collect_names(names, body, {"actual", "also"})
        self.assertEqual(names[body], {"actual"})
        collect_names(names, body, {"other"})
        collect_names(names, body, {"actual"})
        self.assertEqual(names[body], set())

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld"), "needs clang and LLD")
    def test_linked_elf(self):
        from build_vmlinux import build, load
        asm = """
.section .note.xen,"a",@note
.balign 4
.long 4,4,3
.asciz "Xen"
.long 42
.text
.globl entry
.type entry,@function
.type alias,@function
entry:
alias:
.fill 24,1,0x11
.size entry,.-entry
.size alias,.-alias
.type tiny,@function
tiny:
.long 42
.size tiny,.-tiny
.type unsized,@function
unsized:
.long 43
.globl __cfi_jt_start, __cfi_jt_end
__cfi_jt_start:
.type stub,@function
stub:
.fill 40,1,0x22
.size stub,.-stub
__cfi_jt_end:
.section .init.text,"ax"
.type init,@function
init:
.fill 300,1,0x33
.size init,.-init
.section .rodata,"a"
.globl linux_banner
.type linux_banner,@object
linux_banner:
.asciz "Linux version 5.10.209-android12-9-test (fixture)"
.size linux_banner,.-linux_banner
.data
.type data_not_a_function,@function
data_not_a_function:
.fill 88,1,0x44
.size data_not_a_function,.-data_not_a_function
"""
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp)
            for triple, target in [("aarch64", "arm/64"), ("i386", "x86/32"),
                                   ("x86_64", "x86/64")]:
                with self.subTest(triple=triple):
                    obj, elf = dest / "probe.o", dest / "probe"
                    subprocess.run(["clang", "-target", triple + "-linux-gnu",
                                    "-c", "-x", "assembler", "-o", obj, "-"],
                                   input=asm, check=True, text=True)
                    subprocess.run(["ld.lld", "--build-id=sha1", "-e", "entry",
                                    "-o", elf, obj], check=True)
                    audit = dest / "audit"
                    build([("test", str(elf), str(elf))], dest, audit)
                    meta = json.loads((dest / target / "vmlinux.sources.json").read_text())
                    source = meta["sources"]["test"]
                    self.assertRegex(source["build_id"], "^[0-9a-f]{40}$")
                    different_id = dest / "different-id"
                    build_id = bytes.fromhex(source["build_id"])
                    different_id.write_bytes(elf.read_bytes().replace(build_id, b"x" * len(build_id)))
                    with self.assertRaisesRegex(ValueError, "build ID mismatch"):
                        load("wrong-build", elf, different_id)
                    self.assertEqual(source["release"], "5.10.209-android12-9-test")
                    self.assertEqual(source["function_symbols"], 6)
                    self.assertEqual(source["status"], {"emitted": 2, "short": 1,
                                                        "zero_size": 1, "cfi_table": 1})
                    pack = (dest / target / source["file"]).read_text().splitlines()
                    self.assertEqual(pack, [linked_pattern(b"\x11" * 24, ["entry", "alias"]),
                                            linked_pattern(b"\x33" * 300, ["init"]), "---"])
                    with gzip.open(audit / "test.tsv.gz", "rt") as stream:
                        rows = stream.read()
                    self.assertIn(hashlib.sha256(b"\x22" * 40).hexdigest(), rows)
                    self.assertNotIn("data_not_a_function", rows)
                    other = dest / "different"
                    other.write_bytes(elf.read_bytes().replace(b"\x33" * 300, b"\x55" * 300))
                    with self.assertRaisesRegex(ValueError, "mismatch"):
                        load("bad", elf, other)
                    with self.assertRaisesRegex(ValueError, "linked"):
                        load("unlinked", obj, None)


if __name__ == "__main__":
    unittest.main()
