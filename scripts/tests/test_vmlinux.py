"""Executable ELF extents and NeverD candidates are different inventories."""

import gzip
import hashlib
import importlib.util
import json
import re
from collections import Counter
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
    def test_check_map_vetoes_wrong_or_absent_aliases_without_adding_names(self):
        from build_vmlinux import conflicting_patterns, load_check
        body = bytes(range(32)) + b"123456789"
        clash = body[:32] + b"123456" + bytes.fromhex("8ffb00")
        claims = {body: {"f", "also"}}
        head = bytes(56) + b"ARM\x64" + bytes(4)
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "Image"
            symbols = Path(temp) / "offsets.map"
            image.write_bytes(head + body)
            for table, expected in [
                ("40 T f\n40 t also\n40 T other\n", set()),
                ("40 T f\n", {body}),
                ("40 T other\n", {body}),
                ("44 T f\n44 t also\n", {body}),
            ]:
                symbols.write_text("0 T _text\n" + table)
                check = load_check(image, symbols)
                self.assertEqual(conflicting_patterns(claims, [], [check]), (expected, set()))
                self.assertEqual(claims, {body: {"f", "also"}})
            # A second occurrence off entry is disqualifying even if the first agrees.
            symbols.write_text("0 T _text\n40 T f\n40 T also\n")
            image.write_bytes(head + body + body)
            self.assertEqual(conflicting_patterns(claims, [], [load_check(image, symbols)]),
                             ({body}, set()))
            image.write_bytes(head + body + clash)
            self.assertEqual(conflicting_patterns(claims, [], [load_check(image, symbols)]),
                             (set(), {body}))

    def test_check_map_rejects_unusable_references(self):
        from build_vmlinux import load_check
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "Image"
            image.write_bytes(bytes(56) + b"ARM\x64" + bytes(36))
            symbols = Path(temp) / "offsets.map"
            for table in ("", "40 T f\n", "0 T _text\n", "0 T _text\n60 T f\n",
                          "0 T _text\n40 D data\n", "0 T _text\n40 t\n"):
                symbols.write_text(table)
                with self.assertRaises(ValueError, msg=table):
                    load_check(image, symbols)
            image.write_bytes(bytes(96))
            symbols.write_text("0 T _text\n40 T f\n")
            with self.assertRaisesRegex(ValueError, "arm64 Image"):
                load_check(image, symbols)

    def test_cli_checks_all_aliases_and_auto_name_evidence(self):
        from check_vmlinux_matches import score
        nm = ["1000 0010 T foo", "1000 0010 T alias", "1000 0008 T short"]
        good = {"addr": "0x1000", "name": "foo", "auto_name": "alias", "func_len": 16,
                "aliases": ["alias"], "name_evidence": "image_symbol"}
        for aliases in (["alias", "unlisted"], ["alias", "short"]):
            stats = score(nm, [good, dict(good, aliases=aliases)], 0)
            self.assertEqual(stats["invalid_alias_rows"], 1)
            self.assertEqual(stats["exact_name_and_size"], 1)
        for row in (dict(good, aliases=[]), dict(good, name_evidence="none"),
                    dict(good, aliases=["short"], auto_name="short")):
            self.assertEqual(score(nm, [row], 0)["wrong_auto"], 1)
        self.assertEqual(score(nm, [good], 0)["wrong_auto"], 0)

    def test_cli_does_not_certify_saved_json(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "verified.json"
            run = subprocess.run([sys.executable, SCRIPTS / "check_vmlinux_matches.py",
                                  "vmlinux", "Image", "saved.json", "--verified-json", output],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertIn("require --run", run.stderr)
            self.assertFalse(output.exists())

    def test_linked_body(self):
        data = bytes(range(256)) * 2
        with self.assertRaises(ValueError):
            linked_pattern(data[:15], ["tiny"])
        self.assertEqual(linked_pattern(data[:16], ["short"]),
                         data[:16].hex().upper() + " 00 0000 0010 :0000 short")
        self.assertEqual(linked_pattern(data[:32], ["exact"]),
                         data[:32].hex().upper() + " 00 0000 0020 :0000 exact")
        self.assertEqual(linked_pattern(data, ["long"]),
                         f"{data[:32].hex().upper()} 00 0000 0200 :0000 long "
                         f"{data[32:].hex().upper()}")

    def test_equal_crc_never_substitutes_for_function_bytes(self):
        lead = bytes(range(32))
        for rest in (b"", b"." * 246, b"." * 246 + b"tail" * 50):
            a = lead + b"123456789" + rest
            b = lead + b"123456" + bytes.fromhex("8ffb00") + rest
            self.assertEqual(crc16(a[32:287]), crc16(b[32:287]))
            self.assertEqual(a[287:], b[287:])
            self.assertNotEqual(linked_pattern(a, ["f"]), linked_pattern(b, ["f"]))
            self.assertEqual(linked_pattern(a, ["f"]).split()[-1], a[32:].hex().upper())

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
        claims = {data: {"f"} for data in (short, medium, body, long)}
        self.assertEqual(conflicting_patterns(claims, [(code, valid)]), ({short, medium}, {body}))
        self.assertEqual(conflicting_patterns({long: {"f"}}, [(b"x" + long, set())]), ({long}, set()))
        self.assertEqual(conflicting_patterns({short: {"f"}}, [(short, {(0, 16)})]), (set(), set()))

    def test_crc_only_collision_is_not_a_literal_collision(self):
        from build_vmlinux import conflicting_patterns
        # The same literal tail and CRC can still hide a different 255-byte window.
        lead = bytes(range(32))
        tail = b"Z" * 37
        first = lead + b"123456789" + b"." * 246 + tail
        other = lead + b"123456" + bytes.fromhex("8ffb00") + b"." * 246 + tail
        self.assertNotEqual(linked_pattern(first, ["f"]), linked_pattern(other, ["f"]))
        regions = [(first + other, {(0, len(first))})]
        self.assertEqual(conflicting_patterns({first: {"f"}}, regions), (set(), {first}))
        # A literal match at a non-function offset is still disqualifying.
        rejected, _ = conflicting_patterns({first: {"f"}}, [(other + first, set())])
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

    def test_cli_report_counts_distinct_entries_and_wrong_names(self):
        from check_vmlinux_matches import score
        nm = ["1000 0010 T foo", "1000 0010 T alias", "1010 0020 t bar", "1030 0010 D data"]
        matches = [
            {"addr": "0x0", "name": "foo", "auto_name": "alias", "func_len": 16,
             "aliases": ["alias"], "name_evidence": "image_symbol"},
            {"addr": "0x0", "name": "alias", "auto_name": "", "func_len": 16},
            {"addr": "0x10", "name": "foo", "auto_name": "foo", "func_len": 32},
            {"addr": "0x30", "name": "data", "auto_name": "", "func_len": 16},
        ]
        self.assertEqual(score(nm, matches, 0x1000), {
            "rows": 4, "addresses": 3, "exact_name": 1, "exact_name_and_size": 1,
            "different_name_rows": 1, "different_size_rows": 0, "unknown_rows": 1,
            "padded_helper_rows": 0, "auto": 2, "wrong_auto": 1,
            "invalid_alias_rows": 0, "verified_addresses": 1,
        })
        matches[2].update(name="bar", func_len=16, auto_name="")
        stats = score(nm, matches, 0x1000)
        self.assertEqual(stats["exact_name"], 2)
        self.assertEqual(stats["exact_name_and_size"], 1)
        self.assertEqual(stats["different_size_rows"], 1)
        self.assertEqual(stats["wrong_auto"], 0)
        # A second matching row at the same address must not hide a wrong size.
        matches.append(dict(matches[2], func_len=32))
        stats = score(nm, matches, 0x1000)
        self.assertEqual(stats["exact_name_and_size"], 2)
        self.assertEqual(stats["different_size_rows"], 1)

    def test_padded_helper_is_not_excused_by_an_exact_supplement(self):
        from check_vmlinux_matches import score
        symbols = ["1000 002C T rb_first"]
        helper = {"addr": "0x1000", "name": "rb_first", "auto_name": "",
                  "func_len": 48, "library": "rbtree"}
        exact = dict(helper, func_len=44, library="vmlinux-test")
        self.assertEqual(score(symbols, [helper], 0)["different_size_rows"], 1)
        for pair in ([helper, exact], [exact, helper]):
            stats = score(symbols, pair, 0)
            self.assertEqual(stats["different_size_rows"], 1)
            self.assertEqual(stats["padded_helper_rows"], 1)
            self.assertEqual(stats["verified_addresses"], 0)
        for bad in (dict(helper, func_len=40), dict(helper, library="vmlinux-other")):
            self.assertEqual(score(symbols, [exact, bad], 0)["different_size_rows"], 1)

    def test_strict_subset_keeps_only_uncontested_function_extents(self):
        from check_vmlinux_matches import score
        nm = ["1000 0010 T foo", "1000 0010 T alias", "1010 0020 t label", "1030 0010 t ok"]
        functions = {(0, 16): {"foo", "alias"}, (48, 16): {"ok"}}
        good = {"addr": "0x0", "name": "foo", "auto_name": "foo", "func_len": 16,
                "aliases": ["alias"], "name_evidence": "image_symbol"}
        keep = {"addr": "0x30", "name": "ok", "auto_name": "", "func_len": 16}
        label = {"addr": "0x10", "name": "label", "auto_name": "", "func_len": 32}
        for other in (dict(good, aliases=["bad"]), dict(good, auto_name="alias"),
                      dict(good, name_evidence="none"), dict(good, func_len=32)):
            accepted = []
            stats = score(nm, [good, label, keep, other], 0x1000,
                          functions=functions, accepted=accepted)
            self.assertEqual(accepted, [keep])
            self.assertEqual(stats["verified_addresses"], 1)
            self.assertGreater(stats["different_size_rows"], 0)

    def test_kernel_matrix(self):
        # Derive coverage from the kernel banner and arm64 boot header. Neither
        # an extra label nor a duplicate of the same ELF fills a missing cell.
        root = SCRIPTS.parent / "linux-kernel"
        public = json.loads((root.parent / "validation/linux-kernel/sources.json").read_text())
        builds = set()
        gki = Counter()
        debian = set()
        images = set()
        binaries = set()
        vetoes = set()
        for target in TARGETS.values():
            manifest = json.loads((root / target / "vmlinux.sources.json").read_text())
            helpers = json.loads((root / target / "rbtree.sources.json").read_text())
            sized = {key.removeprefix("sized-"): value for key, value in helpers["checks"].items()
                     if key.startswith("sized-")}
            self.assertTrue(sized, target)
            # A helper can pass a size check and still collide with another
            # kernel's wrapper. Check every donor, including non-Debian ELFs.
            checked = set(helpers["checks"].values()) | {
                row["text_sha256"] for row in helpers["sources"].values()}
            for label, source in manifest["sources"].items():
                self.assertIn(source["sections"][".text"], checked, label)
            for label, digest in sized.items():
                self.assertEqual(digest, manifest["sources"][label]["sections"][".text"])
            if target == "arm/64":
                checks = manifest["check_maps"]
                self.assertTrue(any(c["veto_occurrences"] for c in checks))
                for control in checks:
                    self.assertRegex(control["image_sha256"], r"^[0-9a-f]{64}$")
                    self.assertRegex(control["map_sha256"], r"^[0-9a-f]{64}$")
                    self.assertGreater(control["addresses"], 1)
                    self.assertNotIn(control["image_sha256"], vetoes)
                    vetoes.add(control["image_sha256"])
            else:
                self.assertNotIn("check_maps", manifest)
            for label, source in manifest["sources"].items():
                self.assertTrue(source["build_id"], label)
                self.assertNotIn(source["build_id"], builds)
                builds.add(source["build_id"])
                binaries.add(source["vmlinux_sha256"])
                if source["image_sha256"]:
                    self.assertNotIn(source["image_sha256"], images)
                    images.add(source["image_sha256"])
                release = source.get("release")
                self.assertTrue(release, label)
                self.assertGreater(source["status"].get("emitted", 0), 0, label)
                if label.startswith("Debian-"):
                    self.assertTrue(source["image_sha256"], label)
                    origin = public.pop(label)
                    self.assertEqual(origin["kind"], "debian")
                    for key in ("image", "vmlinux"):
                        self.assertRegex(origin[key]["deb_sha256"], r"^[0-9a-f]{64}$")
                        self.assertTrue(origin[key]["member"].startswith("./"))
                    debian.add((target, ".".join(release.split(".")[:2])))
                elif label.startswith("GKI-"):
                    self.assertEqual(target, "arm/64")
                    self.assertTrue(source["image_sha256"], label)
                    match = re.match(r"(\d+\.\d+)\.\d+-(android\d+)-", release)
                    self.assertIsNotNone(match, label)
                    branch = f"{match[2]}-{match[1]}"
                    size = source["page_size"]
                    self.assertIn(size, (4096, 16384))
                    self.assertTrue(label.startswith(f"GKI-{branch}-{size // 1024}k-"), label)
                    origin = public.pop(label)
                    self.assertEqual(origin["kind"], "android-ci")
                    target_name = "kernel_aarch64_16k" if size == 16384 else "kernel_aarch64"
                    build = label.rsplit("-", 1)[-1]
                    prefix = f"https://ci.android.com/builds/submitted/{build}/{target_name}/latest/"
                    for key in ("Image", "vmlinux"):
                        self.assertEqual(origin[key], prefix + key)
                    gki[branch, size] += 1
        self.assertFalse(public)
        self.assertTrue(images.isdisjoint(vetoes))
        held = json.loads((root.parent / "validation/linux-kernel/holdouts.json").read_text())
        self.assertEqual({s["target"] for s in held.values()}, set(TARGETS.values()))
        for version in ("android12", "android13"):
            releases = {label.split("-")[0] for label, entry in held.items()
                        if entry["target"] == "arm/64" and
                        re.match(rf"5\.10\.\d+-{version}-", label)}
            self.assertGreaterEqual(len(releases), 2, version)
        for label, source in held.items():
            self.assertRegex(source["build_id"], r"^[0-9a-f]+$", label)
            for key in ("vmlinux_sha256", "image_sha256"):
                self.assertRegex(source[key], r"^[0-9a-f]{64}$", label)
            self.assertNotIn(source["build_id"], builds, label)
            self.assertNotIn(source["vmlinux_sha256"], binaries, label)
            self.assertNotIn(source["image_sha256"], images | vetoes, label)
            builds.add(source["build_id"])
            binaries.add(source["vmlinux_sha256"])
            images.add(source["image_sha256"])
        for branch in ("android12-5.10", "android13-5.10"):
            self.assertGreaterEqual(gki[branch, 4096], 5, branch)
        for branch in ("android13-5.15", "android14-5.15", "android14-6.1"):
            self.assertGreaterEqual(gki[branch, 4096], 2, branch)
        for branch in ("android15-6.6", "android16-6.12", "android17-6.18"):
            self.assertIn((branch, 4096), gki)
            self.assertGreaterEqual(gki[branch, 16384], 2, branch)
        for target in TARGETS.values():
            for series in ("4.19", "5.10", "6.1"):
                self.assertIn((target, series), debian)
        for target in ("arm/64", "x86/64"):
            for series in ("6.12", "7.3"):
                self.assertIn((target, series), debian)

    def test_published_packs(self):
        for target in TARGETS.values():
            root = SCRIPTS.parent / "linux-kernel" / target
            data = json.loads((root / "vmlinux.sources.json").read_text())
            self.assertEqual(data["target"], target)
            helpers = (root / "rbtree.pat").read_text().splitlines()
            self.assertEqual(helpers[-1], "---")
            for row in helpers[:-1]:
                self.assertEqual(row.split()[1:3], ["00", "0000"])
            self.assertEqual(data["verified_rbtree_patterns"], len(helpers) - 1)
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
                    self.assertEqual(blob.count(b" 00 0000 "), rows)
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

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld") and
                         importlib.util.find_spec("elftools"), "needs clang, LLD and pyelftools")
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
                    self.assertEqual(meta["verified_rbtree_patterns"], 0)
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
