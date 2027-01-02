"""Tests for filter_user_library_patterns.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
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

    def test_owner_behind_function_pointer_returns_and_operators(self):
        table = {
            "?a": "public: int (__cdecl * __cdecl std::storage<int>::load(int) const)(void *)",
            "?b": "public: void (__cdecl *& __thiscall std::map<int>::operator[](int))(void)",
            "?c": "bool __cdecl std::operator<<<char>(class std::stream &, int)",
            "?d": "void __cdecl `dynamic initializer for `public: static int std::x::y''(void)",
            "?e": "void __cdecl `dynamic atexit destructor for '`class std::string __cdecl "
                  "lib::f(void)'::`2'::cache''(void)",
            "?f": "class std::string (__cdecl * __cdecl lib::get(void))(int)",
        }
        for name in "?a ?b ?c ?d".split():
            self.assertEqual(filt.reason(line(name), table, 48), "standard_library", name)
        for name in "?e ?f".split():
            self.assertIsNone(filt.reason(line(name), table, 48), name)

    def test_generic_lambdas_and_header_runtime(self):
        table = {
            "?a": "public: auto __cdecl <lambda_0123>::operator()<int>(int) const",
            "?b": "void __cdecl lib::each<class <lambda_0123>>(int)",
            "?c": "bool __cdecl isfinite<float>(float)",
            "?d": "float __cdecl lib::ldexp(float)",
        }
        self.assertEqual(filt.reason(line("?a"), table, 48), "opaque_name")
        self.assertEqual(filt.reason(line("?c"), table, 48), "c_runtime")
        self.assertEqual(filt.reason(line("_WspiapiLoad"), table, 48), "c_runtime")
        for name in ("?b", "?d", "log_init", "expand"):
            self.assertIsNone(filt.reason(line(name), table, 48), name)

    def test_aliases_on_one_line_are_not_rivals(self):
        both = line("a") + " :0000 b"
        self.assertEqual(filt.rivals([both, line("a")]), (set(), set()))
        self.assertEqual(filt.rivals([both, line("c")])[0], {"a", "b", "c"})

    def test_rejects_constrained_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp, "in.pat"), Path(tmp, "out.pat")
            src.write_text(line("a").replace(":0000", "!evidence :0000") + "\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(filt.main([str(src), str(dst)]), 1)
            self.assertFalse(dst.exists())

    def test_local_manifests_claim_no_collected_assets(self):
        # `asset` names a collected release asset that regeneration requires.
        root = Path(__file__).resolve().parents[2]
        for path in root.glob("*/*/*/*.sources.json"):
            record = json.loads(path.read_text(encoding="utf-8"))
            generator = record.get("generator")
            if isinstance(generator, dict) and generator.get("release") == "local-library-objects":
                for source in record["sources"]:
                    self.assertNotIn("asset", source, path.name)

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

    def test_withdraws_only_contradicted_bodies(self):
        published = [line("old"), line("same", changed(10)), line("alone", changed(20))]
        evidence = [line("new"), line("same", changed(10)), line("other", changed(30))]
        self.assertEqual(filt.withdraw_conflicts(published, evidence), published[1:])


if __name__ == "__main__":
    unittest.main()
