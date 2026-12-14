"""A corroborated local match is not a general-purpose kernel signature."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from build_vmlinux import ImageCheck, Section, Source
from build_mapped_kernel import build, project, verify_matches


def donor(body, *names, target="arm/64", cfi=(0, 0)):
    return Source("source", target, {1: Section(".text", 0x1000, body)},
                  {(1, 0, len(body)): set(names)}, cfi, {"vmlinux_sha256": "a" * 64})


def image(data, names):
    return ImageCheck(data, names, {})


A = bytes(range(32))
B = bytes(range(32, 64))


class MappedKernelTests(unittest.TestCase):
    def test_requires_both_names_and_bytes(self):
        ref = image(A + B, {0: {"entry", "map_only"}, 32: {"other"}})
        rows, sites = project(ref, [donor(A, "entry", "elf_only"), donor(B, "entry")])
        self.assertEqual(len(rows), 1)
        self.assertEqual(set(sites), {0})
        self.assertEqual(sites[0]["sources"], {"entry": "a" * 64})
        self.assertEqual(sites[0]["donor_size"], 32)
        self.assertNotIn("map_only", rows[0])
        self.assertNotIn("elf_only", rows[0])
        self.assertFalse(project(ref, [donor(A[:-1] + b"x", "entry")])[0])

    def test_aliases_must_agree_at_all_occurrences(self):
        ref = image(A + A, {0: {"f", "alias"}, 32: {"alias", "g"}})
        rows, sites = project(ref, [donor(A, "f", "alias", "g")])
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].endswith(":0000 alias"))
        self.assertEqual(set(sites), {0, 32})
        for entry in sites.values():
            self.assertEqual(set(entry["sources"]), {"alias"})
        self.assertFalse(project(ref, [donor(A, "f", "g")])[0])

    def test_unlisted_interior_and_unaligned_occurrences_veto_every_copy(self):
        for ref in (image(A + A, {0: {"f"}}),
                    image(A + b"x" + A, {0: {"f"}, 33: {"f"}}),
                    image(A + A, {0: {"f"}, 32: {"f"}, 48: {"interior"}}),
                    image(A + A, {0: {"f"}, 32: {"g"}})):
            with self.subTest(names=ref.names):
                self.assertEqual(project(ref, [donor(A, "f")]), ([], {}))

    def test_never_chooses_between_competing_donor_sizes(self):
        ref = image(A + B, {0: {"f"}})
        short, long = donor(A, "f"), donor(A + B, "f")
        for sources in ([short, long], [long, short]):
            self.assertEqual(project(ref, sources), ([], {}))
        # An unproved alternative must not lengthen a supported short body.
        self.assertEqual(project(ref, [short, donor(A + B, "g")])[1][0]["donor_size"], 32)

    def test_reuses_kernel_eligibility_and_target_rules(self):
        ref = image(A, {0: {"f"}})
        for src in (donor(A[:12], "f"), donor(A[:17], "f"),
                    donor(A, "f", cfi=(0x1000, 0x1020))):
            self.assertEqual(project(ref, [src]), ([], {}))
        with self.assertRaisesRegex(ValueError, "arm64"):
            project(ref, [donor(A, "f", target="x86/64")])

    def test_only_writes_replayed_bytes_to_a_new_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            img, table, out = root / "Image", root / "names.map", root / "local"
            img.write_bytes(bytes(56) + b"ARM\x64" + bytes(4) + A)
            table.write_text("0 T _text\n40 T entry\n")
            row = {"addr": "0x40", "name": "entry", "func_len": 32, "auto_name": ""}
            seen = []

            def replay(command):
                self.assertEqual(command[:4], ["neverd", "sigs", img.resolve(), "--sig-file"])
                seen.append(command[4].read_bytes())
                return json.dumps([row])

            with patch("build_mapped_kernel.load", return_value=donor(A, "entry")):
                with self.assertRaisesRegex(ValueError, "duplicate donor"):
                    build(img, table, ["one", "two"], "neverd", out)
                with patch("subprocess.check_output", return_value="[]"):
                    with self.assertRaisesRegex(ValueError, "no replay"):
                        build(img, table, ["one"], "neverd", out)
                self.assertFalse(out.exists())
                with patch("subprocess.check_output", side_effect=replay):
                    receipt = build(img, table, ["one"], "neverd", out)
            self.assertTrue(receipt["target_only"])
            self.assertEqual(receipt["image_sha256"], hashlib.sha256(img.read_bytes()).hexdigest())
            self.assertEqual(receipt["matched_addresses"], 1)
            self.assertEqual(receipt["automatic"], 0)
            self.assertEqual((out / receipt["file"]).read_bytes(), seen[0])
            self.assertEqual(json.loads((out / "receipt.json").read_bytes()), receipt)
            self.assertTrue(json.loads((out / "sites.jsonl").read_bytes())["matched"])
            with self.assertRaises(FileExistsError):
                build(img, table, ["one"], "neverd", out)

    def test_replay_must_not_treat_a_string_as_a_list_of_aliases(self):
        sites = {0: {"donor_size": 32, "sources": {"f": "donor", "g": "donor"}}}
        row = {"addr": "0x0", "func_len": 32, "name": "f", "aliases": "g", "auto_name": ""}
        with self.assertRaises(ValueError):
            verify_matches([row], sites)

    def test_replay_must_be_nonempty_and_supported(self):
        ref = image(A + B, {0: {"entry", "alias"}, 32: {"g"}})
        _, sites = project(ref, [donor(A, "entry", "alias"), donor(B, "g")])
        good = {"addr": "0x0", "name": "entry", "aliases": ["alias"], "func_len": 32,
                "auto_name": "alias", "name_evidence": "image_symbol"}
        self.assertEqual(verify_matches([good], sites), {0: "alias"})
        self.assertEqual(verify_matches([dict(good, auto_name="")], sites), {0: ""})
        for bad in ([], [dict(good, addr="0x4")], [dict(good, func_len=28)],
                    [dict(good, aliases=["wrong"])], [dict(good, auto_name="unlisted")],
                    [dict(good, name_evidence="none")], [good, dict(good, auto_name="entry")]):
            with self.subTest(rows=bad), self.assertRaises(ValueError):
                verify_matches(bad, sites)


if __name__ == "__main__":
    unittest.main()
