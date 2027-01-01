"""Tests for filter_user_library_patterns.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import filter_user_library_patterns as filt  # noqa: E402

BODY = bytes(range(64)).hex().upper()


def line(name, body=BODY):
    return f"{body} 00 0000 {len(body) // 2:04X} :0000 {name}"


def changed(offset, body=BODY):
    return body[:2 * offset] + "FF" + body[2 * offset + 2:]


class FilterTests(unittest.TestCase):
    def test_keeps_distinct_library_routine(self):
        self.assertIsNone(filt.reason(line("Curl_easy_init"), {}, 48))
        self.assertIsNone(filt.reason(line("str_len"), {}, 48))

    def test_drops_generic_classes(self):
        cases = {
            "__ehhandler$?f@@YAXXZ": "exception_funclet",
            "?dtor$0@?0??f@@YAXXZ@4HA": "exception_funclet",
            "??R<lambda_0123>@@QBE@XZ": "opaque_name",
            "??@" + "a" * 32 + "@": "opaque_name",
            "_fprintf": "c_runtime",
            "_vsnprintf_s_l": "c_runtime",
            "wmemcmp": "c_runtime",
        }
        for name, why in cases.items():
            self.assertEqual(filt.reason(line(name), {}, 48), why, name)

    def test_standard_library_owner(self):
        table = {
            "?a": "private: struct `void __thiscall lib::f(int)'::`4'::R * __thiscall "
                  "std::vector<struct lib::R>::push(void)",
            "?b": "class std::vector<int> __cdecl lib::make(void)",
        }
        self.assertEqual(filt.reason(line("?a"), table, 48), "standard_library")
        self.assertIsNone(filt.reason(line("?b"), table, 48))

    def test_counts_only_stated_bytes(self):
        self.assertEqual(filt.stated_bytes("AA..BB", 4, 10, "CC..DD"), 8)
        self.assertEqual(filt.reason(line("f", BODY[:64]), {}, 48), "few_stated_bytes")

    def test_rivals(self):
        shared, near = filt.rivals([line("a"), line("b"), line("c", changed(20))])
        self.assertEqual(shared, {"a", "b"})
        self.assertEqual(filt.reason(line("c", changed(20)), {}, 48, shared, near),
                         "near_identical_sibling")
        self.assertEqual(filt.reason(line("a", changed(30)), {}, 48, shared, near),
                         "shared_in_other_version")

    def test_anonymous_namespace_hash_is_one_identity(self):
        shared, near = filt.rivals([line("?f@?A0x12@@YAXXZ"), line("?f@?A0x34@@YAXXZ")])
        self.assertEqual((shared, near), (set(), set()))


if __name__ == "__main__":
    unittest.main()
