"""Offline checks for Unreal provenance, collisions and component boundaries."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import unreal_db as ue
import unreal_pe

SERIES = ue.load("serialization.json")["series"]
DB = ue.load("fingerprints.json")
SYMBOLS = ue.load("symbols.json")
PIN = r"^https://github\.com/[^/]+/[^/]+/blob/[a-f0-9]{40}/.+$"


def prefix(*values):
    return (ue.TAG + struct.pack("<" + "i" * len(values), *values)).ljust(32, b"\0")


def export_pe(names):
    # One synthetic x64 export section. No executable code.
    image = bytearray(0x800)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    struct.pack_into("<4sHH12xH", image, 64, b"PE\0\0", 0x8664, 1, 240)
    struct.pack_into("<H", image, 88, 0x20B)
    struct.pack_into("<III", image, 196, 3, 0x1000, 1024)
    image[328:336] = b".edata\0\0"
    struct.pack_into("<IIIIIIHHI", image, 336, 1024, 0x1000, 1024, 512,
                     0, 0, 0, 0, 0)
    table = 0x1100
    module = 0x11F0
    strings = 0x1200
    image[512 + module - 0x1000:512 + module - 0x1000 + 9] = b"Test.dll\0"
    encoded = []
    cursor = strings
    for name in names:
        data = name.encode("ascii") + b"\0"
        encoded.append((cursor, data))
        cursor += len(data)
    struct.pack_into("<IIHHIIIIIII", image, 512, 0, 0, 0, 0, module,
                     1, len(names), len(names), table + 4 * len(names), table,
                     table + 8 * len(names))
    for index, (rva, data) in enumerate(encoded):
        offset = 512 + rva - 0x1000
        image[offset:offset + len(data)] = data
        struct.pack_into("<I", image, 512 + table - 0x1000 + 4 * index, rva)
        struct.pack_into("<H", image, 512 + table + 8 * len(names) - 0x1000 +
                         2 * index, index)
    return image


def import_pe(names):
    # One synthetic x64 import section. No executable code.
    image = bytearray(0x800)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    struct.pack_into("<4sHH12xH", image, 64, b"PE\0\0", 0x8664, 1, 240)
    struct.pack_into("<H", image, 88, 0x20B)
    struct.pack_into("<I", image, 196, 3)
    struct.pack_into("<II", image, 208, 0x1000, 1024)
    image[328:336] = b".idata\0\0"
    struct.pack_into("<IIIIIIHHI", image, 336, 1024, 0x1000, 1024, 512,
                     0, 0, 0, 0, 0)
    struct.pack_into("<IIIII", image, 512, 0x1180, 0, 0, 0x1100, 0x1180)
    module = b"UnrealEditor-CoreUObject.dll\0"
    image[768:768 + len(module)] = module
    cursor = 0x1200
    for slot, name in enumerate(names):
        rva = 0x1180 + 8 * slot
        struct.pack_into("<Q", image, 512 + rva - 0x1000, cursor)
        data = struct.pack("<H", slot) + name.encode("ascii") + b"\0"
        offset = 512 + cursor - 0x1000
        image[offset:offset + len(data)] = data
        cursor += len(data)
    return image


def version_pe(product):
    # One synthetic x64 resource section. No executable code.
    def block(name, value=b"", child=b"", text=True):
        name = (name + "\0").encode("utf-16le")
        tail = name + bytes(-(6 + len(name)) % 4) + value + child
        units = len(value) // 2 if text else len(value)
        return struct.pack("<HHH", 6 + len(tail), units, int(text)) + tail

    field = block("ProductVersion", (product + "\0").encode("utf-16le"))
    table = block("040904b0", child=field)
    fixed = struct.pack("<IIHHHH", 0xFEEF04BD, 0x10000, 2, 5, 0, 1).ljust(52, b"\0")
    resource = block("VS_VERSION_INFO", fixed, block("StringFileInfo", child=table), False)
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    struct.pack_into("<4sHH12xH", image, 64, b"PE\0\0", 0x8664, 1, 240)
    struct.pack_into("<H", image, 88, 0x20B)
    struct.pack_into("<I16xII", image, 88 + 108, 16, 0x1000, 512)
    struct.pack_into("<III", image, 328 + 12, 0x1000, 512, 512)
    for pos, key, ptr in [(0, 16, 0x80000018), (24, 1, 0x80000030), (48, 1033, 72)]:
        struct.pack_into("<HII", image, 512 + pos + 14, 1, key, ptr)
    struct.pack_into("<II", image, 512 + 72, 0x1060, len(resource))
    image[608:608 + len(resource)] = resource
    return image


class DatabaseTests(unittest.TestCase):
    def test_inventory_and_sources(self):
        inventory = ue.ROOT / "docs/unreal-release-inventory.json"
        labels = {r["series"] for r in json.loads(inventory.read_text(encoding="utf-8"))["release_series"]}
        self.assertEqual(labels, set(SERIES) | {"UE3/UDK"})
        for url in ue.load("serialization.json")["sources"].values():
            self.assertRegex(url, PIN)
        for label, row in SERIES.items():
            expected = {"uassetapi", "cue4parse"}
            if label.startswith("4."):
                expected.add("ueviewer")
            self.assertEqual(set(row), expected)
            for value in row.values():
                self.assertIs(type(value), int)
                self.assertTrue(0 < value < 1000 if label[0] == "4" else value >= 1000)
                self.assertIn(label, ue.serialization(SERIES, int(label[0]), value)["candidates"])

    def test_unique_pinned_files(self):
        seen = set()
        for group, status in (("files", "exact_file"), ("controls", "out_of_scope")):
            for row in DB[group]:
                self.assertRegex(row["source"], PIN)
                self.assertRegex(row["git_blob"], r"^[a-f0-9]{40}$")
                digest = row["sha256"]
                self.assertRegex(digest, r"^[a-f0-9]{64}$")
                self.assertGreater(row["size"], 0)
                self.assertNotIn(digest, seen)
                seen.add(digest)
                self.assertEqual(ue.lookup(DB, digest), {"status": status, "record": row})
        self.assertEqual(ue.lookup(DB, "0" * 64)["status"], "unknown")

    def test_symbol_metadata(self):
        seen = set()
        catalog = ue.load("public-api.json")
        cataloged = {owner + "::" + method
                     for owner, entry in catalog["owners"].items()
                     for method in entry["methods"]}
        self.assertEqual({row["qualified_name"] for row in SYMBOLS["functions"]}, cataloged)
        self.assertEqual(len(SYMBOLS["functions"]), 29)
        self.assertEqual(len(SYMBOLS["globals"]), 4)
        self.assertEqual(len(SYMBOLS["internal_data"]), 1)
        for row in SYMBOLS["functions"]:
            self.assertNotIn(row["id"], seen)
            seen.add(row["id"])
            self.assertRegex(row["source"], PIN)
            self.assertEqual(row["verified_series"], ["5.9"])
            self.assertEqual(row["msvc_export_prefix"],
                             f'?{row["name"]}@{row["class"]}@@')
            owner, name = row["class"], row["name"]
            const = "K" if row["declaration"].rstrip().endswith(" const") else ""
            self.assertEqual(row["itanium_prefix"],
                             f"_ZN{const}{len(owner)}{owner}{len(name)}{name}")
            self.assertTrue(row["api_macro"].endswith("_API"))
        overloaded = next(row for row in SYMBOLS["functions"]
                          if row["qualified_name"] == "FSceneView::DeprojectScreenToWorld")
        self.assertEqual(len(overloaded["overloads"]), 2)
        self.assertEqual(len(ue.symbol_query(SYMBOLS, "world_to_screen")), 5)
        self.assertEqual(ue.symbol_query(SYMBOLS, "processEvent")[0]["id"],
                         "uobject_process_event")
        self.assertEqual({row["id"] for row in SYMBOLS["globals"]},
                         {"gengine", "gworld", "guobjectarray", "guobjectclusters"})
        for row in SYMBOLS["globals"]:
            self.assertRegex(row["source"], PIN)
            self.assertRegex(row["definition_source"], PIN)
            self.assertEqual(row["verified_series"], ["5.9"])
            self.assertTrue(row["msvc_symbol"].startswith("?"))
            self.assertTrue(row["api_macro"].endswith("_API"))
            self.assertEqual(row["macho_symbol"], "_" + row["itanium_symbol"])
        self.assertEqual(ue.symbol_query(SYMBOLS, "GEngine")[0]["id"], "gengine")
        self.assertEqual(ue.symbol_query(SYMBOLS, "GEngine")[0]["symbol_kind"], "global")
        self.assertEqual(SYMBOLS["internal_data"][0]["name"], "NamePoolData")
        self.assertIn("does not export a GNames variable",
                      SYMBOLS["internal_data"][0]["note"])
        anchors = SYMBOLS["internal_data"][0]["anchor_functions"]
        self.assertIn("FNameDebugVisualizer::GetBlocks",
                      {row["name"] for row in anchors})
        for row in anchors:
            self.assertTrue(row["msvc_prefix"].startswith("?"))
            self.assertTrue(row["msvc_prefix"].endswith("@@"))
            self.assertRegex(row["source"], PIN)

    def test_pe_exports(self):
        names = ["?ProcessEvent@UObject@@UEAAXPEAVUFunction@@PEAX@Z",
                 "?ProjectWorldToScreen@UGameplayStatics@@SA_NPEBVAPlayerController@@AEBVFVector@@AEAV?$TVector2@N@@_N@Z",
                 "?GEngine@@3PEAVUEngine@@EA",
                 "?GUObjectArray@@3VFUObjectArray@@A"]
        self.assertEqual(unreal_pe.exports(io.BytesIO(export_pe(names))), set(names))
        evidence = ue.symbol_evidence(SYMBOLS, set(names), "export")
        self.assertEqual(evidence["status"], "export_prefix")
        self.assertEqual({row["id"] for row in evidence["matches"]},
                         {"uobject_process_event",
                          "ugameplaystatics_project_world_to_screen",
                          "gengine", "guobjectarray"})
        global_rows = [row for row in evidence["matches"]
                       if row["symbol_kind"] == "global"]
        self.assertEqual({row["type"] for row in global_rows},
                         {"UEngine*", "FUObjectArray"})
        self.assertEqual(ue.symbol_evidence(SYMBOLS, set(), "export")["status"], "unknown")
        self.assertEqual(ue.symbol_evidence(SYMBOLS, None, "export"),
                         {"status": "unknown", "matches": []})

    def test_pe_imports(self):
        names = ["?ProcessEvent@UObject@@UEAAXPEAVUFunction@@PEAX@Z",
                 "?ProjectWorldToScreen@UGameplayStatics@@SA_NPEBVAPlayerController@@AEBVFVector@@AEAV?$TVector2@N@@_N@Z",
                 "?GEngine@@3PEAVUEngine@@EA",
                 "?GUObjectArray@@3VFUObjectArray@@A"]
        rows = unreal_pe.imports(io.BytesIO(import_pe(names)))
        self.assertEqual([row["name"] for row in rows], names)
        self.assertEqual({row["module"] for row in rows},
                         {"UnrealEditor-CoreUObject.dll"})
        evidence = ue.symbol_evidence(SYMBOLS, [row["name"] for row in rows], "import")
        self.assertEqual(evidence["status"], "import_prefix")
        self.assertEqual({row["id"] for row in evidence["matches"]},
                         {"uobject_process_event",
                          "ugameplaystatics_project_world_to_screen",
                          "gengine", "guobjectarray"})

    def test_shared_and_disputed_versions(self):
        for gen, value, labels in [(4, 517, ["4.21", "4.22", "4.23"]),
                                   (4, 522, ["4.26", "4.27"]),
                                   (5, 1009, ["5.2", "5.3"]),
                                   (5, 1018, ["5.7", "5.8", "5.9"])]:
            result = ue.serialization(SERIES, gen, value)
            self.assertEqual(result["status"], "ambiguous")
            self.assertEqual(result["candidates"], labels)
        disputed = ue.serialization(SERIES, 4, 519)
        self.assertEqual(disputed["status"], "ambiguous")
        self.assertEqual(disputed["disputed"], ["4.26"])
        self.assertEqual(disputed["support"]["4.26"], ["uassetapi"])
        self.assertEqual(ue.serialization(SERIES, 5, 1111)["status"], "unknown")

    def test_headers(self):
        for row in DB["files"]:
            if row["kind"] == "asset":
                values = [row["legacy"], 864, row["ue4"]]
                if row["ue5"] is not None:
                    values.append(row["ue5"])
                result = ue.package(prefix(*values, row["licensee"]), SERIES)
                self.assertEqual(result["package"], {k: row[k] for k in result["package"]})
        self.assertEqual(ue.package(prefix(-4, 434, 0), SERIES)["candidates"], ["4.7"])
        self.assertEqual(ue.package(prefix(-9, 864, 522, 1017, 0), SERIES)["candidates"], ["5.6"])

    def test_unknown_headers(self):
        for data in [prefix(868), prefix(69), prefix(128), prefix(-9, 864, 522, 0, 0),
                     prefix(-8, 864, 522, 1018, 1), prefix(-10, 864, 522, 1017),
                     prefix(-7, 864, 0), prefix(-7, 864, 522)[:31], b"X" * 128]:
            self.assertEqual(ue.package(data, SERIES)["status"], "unknown")

    def test_manifest(self):
        obj = dict(MajorVersion=5, MinorVersion=9, PatchVersion=0, Changelist=0, BranchName="UE5")
        result = ue.manifest(json.dumps(obj).encode(), SERIES)
        self.assertEqual(result["version"], "5.9.0")
        self.assertIsNone(result["changelist"])
        for patch in [dict(MajorVersion=6), dict(Changelist=True), dict(PatchVersion=-1)]:
            self.assertEqual(ue.manifest(json.dumps({**obj, **patch}).encode(), SERIES)["status"],
                             "unknown")

    def test_pe_declarations(self):
        for product, status in [("++UE5+Release-5.2-CL-26001984", "module_declaration"),
                                ("++UE5+Release-5.1-CL-12", "conflict"),
                                ("5.2.1", "unknown")]:
            image = version_pe(product)
            fields = unreal_pe.fields(io.BytesIO(image))
            self.assertEqual(fields["file_version"], "5.2.1.0")
            self.assertEqual(unreal_pe.classify(fields, SERIES)["status"], status)
            self.assertIsNone(unreal_pe.fields(io.BytesIO(image[:650])))
            struct.pack_into("<I", image, 512 + 20, 0x80004000)
            self.assertIsNone(unreal_pe.fields(io.BytesIO(image)))

    def test_no_filename_or_neighbor_inheritance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "UnrealEditor-SurvivalGame.dll"
            image = version_pe("++UE5+Release-5.2-CL-26001984")
            path.write_bytes(image)
            record = {"sha256": hashlib.sha256(image).hexdigest(), "size": len(image)}
            db = {"files": [record], "controls": []}
            self.assertEqual(ue.inspect(path, db, SERIES)["status"], "exact_file")
            path.write_bytes(image + b"changed")
            self.assertEqual(ue.inspect(path, db, SERIES)["status"], "module_declaration")
            path.write_bytes(export_pe(["?ProcessEvent@UObject@@UEAAXPEAVUFunction@@PEAX@Z"]))
            exported = ue.inspect(path, db, SERIES, SYMBOLS)
            self.assertEqual(exported["status"], "unknown")
            lane = exported["unreal_symbols"]["lanes"]["exports"]
            self.assertEqual(lane["matches"][0]["id"], "uobject_process_event")
            path.write_bytes(b"++UE5+Release-5.2-CL-26001984")
            self.assertEqual(ue.inspect(path, db, SERIES)["status"], "unknown")


class PublicApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = ue.load("public-api.json")

    def query(self, name, version="5.9"):
        return ue.api_query(self.catalog, name, version)["matches"]

    def test_header_snapshot_and_declarations(self):
        snapshot = self.catalog["snapshot"]
        self.assertEqual(snapshot["repository"], "https://github.com/UnrealEngine/UnrealEngine")
        self.assertRegex(snapshot["revision"], "^[a-f0-9]{40}$")
        manifests = [x for x in DB["files"] if x["kind"] == "source_manifest"]
        self.assertIn((snapshot["version"], snapshot["repository"] + "/blob/" +
                       snapshot["revision"] + "/" + snapshot["manifest"]),
                      [(x["version"], x["source"]) for x in manifests])
        seen = set()
        for item in self.query(""):
            self.assertRegex(item["source"], PIN)
            self.assertIn("/Runtime/" + item["module"] + "/", item["source"])
            self.assertTrue(item["declarations"])
            for decl in item["declarations"]:
                key = (item["source"], decl["line"])
                self.assertGreater(decl["line"], 0)
                self.assertNotIn(key, seen)
                seen.add(key)
                self.assertTrue(decl["return_type"])
                for param in decl["parameters"]:
                    self.assertTrue(param["type"] and param["name"])
        self.assertEqual(len(seen), 30)
        overloads = self.query("FSceneView::DeprojectScreenToWorld")[0]["declarations"]
        self.assertEqual(sorted(len(x["parameters"]) for x in overloads), [5, 6])

    def test_versioned_sources(self):
        for owner, entry in self.catalog["owners"].items():
            for series, doc in entry["documentation"].items():
                self.assertIn(series, SERIES)
                self.assertTrue(doc["url"].startswith("https://dev.epicgames.com/documentation/"))
                self.assertTrue(doc["url"].endswith("?application_version=" + series))
                self.assertTrue(doc["methods"])
                self.assertEqual(len(set(doc["methods"])), len(doc["methods"]))
                for method in doc["methods"]:
                    self.assertIn(method, entry["methods"])
                    row, = self.query(owner + "::" + method, series)
                    self.assertEqual(row["evidence"], "documented_name")
                    self.assertEqual(row["source"], doc["url"])
                    self.assertNotIn("declarations", row)

    def test_qualified_methods_and_older_editions(self):
        event = self.query("process event")
        self.assertEqual([x["name"] for x in event], ["UObject::ProcessEvent", "AActor::ProcessEvent"])
        self.assertTrue(event[0]["declarations"][0]["virtual"])
        self.assertTrue(event[1]["declarations"][0]["override"])
        self.assertEqual(self.query("AActor::ProcessEvent"), event[1:])
        self.assertEqual(self.query("ProcessEvent", "UE3/UDK"), [])
        self.assertEqual(len(self.query("ProcessEvent", "4.26")), 2)
        self.assertEqual(self.query("ProcessEvent", "6.0"), [])
        self.assertEqual(self.query("World2Screen", "UE3/UDK")[0]["name"], "Canvas.Project")
        self.assertEqual(self.query("UnknownOwner::Project"), [])
        with self.assertRaises(ValueError):
            self.query("   ")

    def test_projection_alias_does_not_replace_literal_names(self):
        results = self.query("World2Screen")
        self.assertEqual(results, self.query("w2s"))
        self.assertEqual(len(results), 12)
        self.assertEqual([r["name"] for r in self.query("WorldToScreen")],
                         ["FSceneView::WorldToScreen"])
        self.assertEqual(len(self.query("ProjectWorldToScreen")), 2)
        self.assertFalse(any("Deproject" in r["name"] for r in results))
        self.assertTrue({"view_screen", "view_pixels", "player_screen", "widget_position"}
                        <= {r["group"] for r in results})

    def test_historical_headers(self):
        history = ue.api_history()
        self.assertEqual(set(history["snapshots"]), set(SERIES) - {"4.27", "5.9"})
        seen = set()
        for series, snap in history["snapshots"].items():
            self.assertRegex(snap["revision"], "^[a-f0-9]{40}$")
            self.assertEqual(snap["version"].rsplit(".", 1)[0], series)
            for item in self.query("", series):
                row = item.get("development_snapshot", item)
                if row["evidence"] == "documented_name":
                    continue
                self.assertEqual(row["evidence"], "development_header")
                for key in ("source", "version_source"):
                    self.assertRegex(row[key], PIN)
                    self.assertIn("/" + snap["revision"] + "/", row[key])
                for d in row["declarations"]:
                    loc = (row["source"], d["line"])
                    self.assertNotIn(loc, seen)
                    seen.add(loc)
                    self.assertGreater(d["line"], 0)
                    self.assertTrue(d["return_type"] and d["parameters"])
        self.assertEqual(len(seen), 970)
        self.assertTrue(self.query("UObject::ProcessEvent", "4.0")[0]["source"].endswith("/UObject.h"))
        self.assertTrue(self.query("WorldToScreen", "4.0")[0]["source"].endswith("/SceneManagement.h"))
        self.assertEqual(self.query("DeprojectMousePositionToWorld", "4.0")[0]
                         ["declarations"][0]["return_type"], "void")
        self.assertEqual(self.query("DeprojectMousePositionToWorld", "4.26")[0]
                         ["declarations"][0]["return_type"], "bool")
        self.assertNotIn("development_snapshot", self.query("ProcessEvent", "4.27")[0])
        self.assertIn("development_snapshot", self.query("UObject::ProcessEvent", "5.8")[0])
        self.assertFalse(self.query("UWidgetLayoutLibrary::GetViewportSize", "4.0"))

    def test_coverage_preserves_gaps(self):
        coverage = ue.api_coverage(self.catalog, "UObject::ProcessEvent")["coverage"]
        self.assertEqual({x["series"] for x in coverage}, set(SERIES) | {"UE3/UDK"})
        for row in coverage:
            self.assertEqual(row["status"], "observed" if row["names"] else "unverified")
        self.assertEqual([x["series"] for x in coverage if x["names"]],
                         [f"4.{minor}" for minor in range(28)] + [f"5.{minor}" for minor in range(10)])


if __name__ == "__main__":
    unittest.main()
