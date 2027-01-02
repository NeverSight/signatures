"""Tests for split_pat.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import split_pat  # noqa: E402


class SplitPatTests(unittest.TestCase):
    def test_small_file_is_left_as_one_part(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "x.pat"
            path.write_bytes(b"abc\n")
            self.assertEqual(split_pat.split_lines(path, 10), [path])
            self.assertEqual(path.read_bytes(), b"abc\n")
            self.assertFalse((Path(scratch) / "x.part2.pat").exists())

    def test_large_file_splits_on_whole_lines_with_part_names(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "x.pat"
            path.write_bytes(b"a" * 49 + b"\n" + b"b" * 49 + b"\n" + b"c\n")
            parts = split_pat.split_lines(path, 50)
            self.assertEqual(parts, [path, Path(scratch) / "x.part2.pat",
                                     Path(scratch) / "x.part3.pat"])
            self.assertEqual(path.read_bytes(), b"a" * 49 + b"\n")
            self.assertEqual((Path(scratch) / "x.part2.pat").read_bytes(), b"b" * 49 + b"\n")
            self.assertEqual((Path(scratch) / "x.part3.pat").read_bytes(), b"c\n")

    def test_balanced_split_uses_multiple_parts(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "x.pat"
            path.write_bytes((b"a" * 30 + b"\n") * 4)
            parts = split_pat.split_lines(path, 64)
            self.assertEqual(len(parts), 2)
            self.assertEqual(sum(len(part.read_bytes()) for part in parts), 124)
            self.assertTrue(all(len(part.read_bytes()) <= 64 for part in parts))

    def test_rejects_non_pat_part_name(self):
        with self.assertRaisesRegex(ValueError, "not a .pat file"):
            split_pat.part_path(Path("x.txt"), 2)


if __name__ == "__main__":
    unittest.main()
