"""Synthetic UBT receipts exercise provenance checks without a licensed engine."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import unreal_sample as sample
import unreal_db as ue


class SampleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "Samples/Games/Lyra"
        self.folder = self.project / "Binaries/Linux"
        self.folder.mkdir(parents=True)
        self.binary = self.folder / "LyraGame"
        self.output = self.root / "sample.json"
        self.script = self.root / "Engine/Build/BatchFiles/Linux/Build.sh"
        self.script.parent.mkdir(parents=True)
        self.script.touch()
        self.manifest = self.root / "Engine/Build/Build.version"
        self.manifest.write_text('{"MajorVersion":5,"MinorVersion":9,"PatchVersion":0}')
        self.entry = ue.load("sample-inputs.json")["samples"][-1]
        for f in self.entry["files"]:
            path = self.root / f["path"]
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"fixture\r\n")
            f["sha256"] = hashlib.sha256(b"fixture\n").hexdigest()
        self.launch = "$(ProjectDir)/Binaries/Linux/LyraGame"
        self.data = {"Launch": self.launch, "TargetName": "LyraGame", "Platform": "Linux",
                     "Configuration": "Development", "TargetType": "Game", "Architecture": "x64",
                     "BuildProducts": [{"Path": self.launch, "Type": "Executable"}]}
        self.receipt = self.folder / "LyraGame.target"

    def simulate(self, command, **kwargs):
        self.assertEqual(command[:5], ["bash", str(self.script), "LyraGame", "Linux", "Development"])
        self.assertTrue(kwargs["check"])
        self.binary.write_bytes(b"fixture only")
        self.receipt.write_text(json.dumps(self.data))

    def run_build(self, action):
        with patch.object(ue, "load", return_value={"samples": [self.entry]}), \
                patch.object(subprocess, "run", side_effect=action):
            return sample.build(self.root, "5.9", "Linux", "Development", self.output)

    def test_catalog(self):
        samples = ue.load("sample-inputs.json")["samples"]
        self.assertEqual(len(samples), 7)
        for item in samples:
            src = ue.api_history()["snapshots"].get(item["series"], ue.load("public-api.json")["snapshot"])
            self.assertEqual(item["revision"], src["revision"])
            project, target = item["files"]
            self.assertTrue(project["path"].endswith("/" + item["project"] + ".uproject"))
            self.assertTrue(target["path"].endswith("/" + item["target"] + ".Target.cs"))
            for f in item["files"]:
                self.assertRegex(f["sha256"], "^[a-f0-9]{64}$")
                self.assertRegex(f["git_blob"], "^[a-f0-9]{40}$")
                self.assertGreater(f["size"], 0)

    def test_exact_file(self):
        result = self.run_build(self.simulate)
        self.assertEqual(sample.read(self.output), result)
        self.assertEqual(sample.match(result, self.binary)["status"], "exact_file")
        self.assertNotIn(str(self.root), self.output.read_text())
        self.binary.write_bytes(b"changed data")
        self.assertEqual(sample.match(result, self.binary)["status"], "unknown")
        with self.assertRaises(ValueError):
            self.run_build(self.simulate)

    def test_failed_or_stale_build_never_writes(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_build(subprocess.CalledProcessError(1, "build"))
        self.binary.write_bytes(b"old")
        self.receipt.write_text(json.dumps(self.data))
        with self.assertRaises(ValueError):
            self.run_build(lambda *a, **k: None)
        self.assertFalse(self.output.exists())

    def test_wrong_receipt(self):
        for key, value in (("Configuration", "Shipping"), ("TargetType", "Editor"),
                           ("Platform", "Win64"), ("BuildProducts", []), ("TargetName", "Editor")):
            with patch.dict(self.data, {key: value}), self.assertRaises(ValueError):
                self.run_build(self.simulate)
        self.data["Launch"] = self.data["BuildProducts"][0]["Path"] = "$(ProjectDir)/../../external"
        (self.root / "external").write_bytes(b"outside")
        with self.assertRaises(ValueError):
            self.run_build(self.simulate)
        self.assertFalse(self.output.exists())

    def test_input_mismatch(self):
        (self.project / "Lyra.uproject").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "input differs"):
            self.run_build(self.simulate)
        self.manifest.write_text('{"MajorVersion":5,"MinorVersion":8,"PatchVersion":0}')
        with self.assertRaisesRegex(ValueError, "series mismatch"):
            self.run_build(self.simulate)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
