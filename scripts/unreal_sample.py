#!/usr/bin/env python3
"""Build a pinned Epic sample game target and fingerprint its whole executable."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import unreal_db


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def inputs(root, series):
    samples = unreal_db.load("sample-inputs.json")["samples"]
    sample, = [s for s in samples if s["series"] == series]
    version_file = root / "Engine/Build/Build.version"
    version = read(version_file)
    numbers = [version[k] for k in ("MajorVersion", "MinorVersion", "PatchVersion")]
    if any(type(n) is not int or n < 0 for n in numbers) or ".".join(map(str, numbers[:2])) != series:
        raise ValueError("engine series mismatch")
    verified = {}
    for item in sample["files"]:
        path = root / item["path"]
        data = path.read_bytes()
        if hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() != item["sha256"]:
            raise ValueError("sample input differs from reference: " + item["path"])
        verified[item["path"]] = hashlib.sha256(data).hexdigest()
    project = root / sample["files"][0]["path"]
    info = {"project": sample["project"], "target": sample["target"], "series": series,
            "version": ".".join(map(str, numbers)), "changelist": version.get("Changelist"),
            "input_reference": sample["revision"], "input_sha256": verified,
            "manifest_sha256": digest(version_file)}
    return project, info


def stamp(path):
    stat = path.stat()
    return (stat.st_ino, stat.st_size, stat.st_mtime_ns)


def collect(folder, info, before):
    """Require a single game launch product in the requested project's output folder."""
    results = []
    for receipt in folder.glob(info["target"] + "*.target"):
        if receipt.is_symlink():
            continue
        data = read(receipt)
        if any(data.get(k) != val for k, val in (
                ("TargetName", info["target"]), ("Platform", info["platform"]),
                ("Configuration", info["configuration"]), ("TargetType", "Game"))):
            continue
        launch = data.get("Launch")
        if not launch or not any(p.get("Type") == "Executable" and p.get("Path") == launch
                                 for p in data.get("BuildProducts", [])):
            continue
        rel = launch.replace("\\", "/")
        if not rel.startswith("$(ProjectDir)/"):
            continue
        path = folder.parent.parent / rel.removeprefix("$(ProjectDir)/")
        if (not path.is_file() or path.is_symlink() or path.parent.resolve() != folder.resolve()
                or path.stat().st_size == 0 or before.get(path.name) == stamp(path)):
            continue
        start = stamp(path)
        sha = digest(path)
        if start != stamp(path):
            raise ValueError("build product changed during hashing")
        results.append({"format_version": 1, "kind": "sample_build", **info,
                        "architecture": data.get("Architecture"), "file": path.name,
                        "size": start[1], "sha256": sha, "receipt_sha256": digest(receipt)})
    if len(results) != 1:
        raise ValueError(f"expected one new game executable, found {len(results)}")
    return results[0]


def build(root, series, platform, configuration, output):
    root = root.resolve()
    project, verified = inputs(root, series)
    info = dict(verified, platform=platform, configuration=configuration)
    batch = root / "Engine/Build/BatchFiles"
    script = batch / ("Build.bat" if platform == "Win64" else "Linux/Build.sh")
    if not script.is_file():
        raise FileNotFoundError(script)
    if output.exists() or not output.parent.is_dir():
        raise ValueError("choose a new output file in an existing directory")
    folder = project.parent / "Binaries" / platform
    before = {p.name: stamp(p) for p in folder.glob("*") if p.is_file() and not p.is_symlink()}
    command = [str(script), info["target"], platform, configuration, "-Project=" + str(project)]
    if platform == "Linux":
        command.insert(0, "bash")
    subprocess.run(command, cwd=root, check=True, stdout=sys.stderr)
    if inputs(root, series)[1] != verified:
        raise ValueError("build inputs changed during compilation")
    record = collect(folder, info, before)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    return record


def match(record, path):
    if record.get("format_version") != 1 or record.get("kind") != "sample_build":
        raise ValueError("expected a sample build record")
    same = record["size"] == path.stat().st_size and record["sha256"] == digest(path)
    return {"status": "exact_file" if same else "unknown"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    choices = [s["series"] for s in unreal_db.load("sample-inputs.json")["samples"]]
    cmd = modes.add_parser("build")
    for sub in (modes.add_parser("check"), cmd):
        sub.add_argument("root", type=Path, help="trusted Epic source tree with engine dependencies")
        sub.add_argument("--series", choices=choices, required=True)
    cmd.add_argument("--configuration", choices=["Development", "Shipping"], default="Development")
    cmd.add_argument("--output", type=Path, required=True)
    verify = modes.add_parser("match")
    verify.add_argument("record", type=Path)
    verify.add_argument("file", type=Path)
    args = parser.parse_args()
    if args.mode == "match":
        result = match(read(args.record), args.file)
    elif args.mode == "check":
        result = {"status": "inputs_match", **inputs(args.root.resolve(), args.series)[1]}
    else:
        platform = {"win32": "Win64", "linux": "Linux"}.get(sys.platform)
        if not platform:
            parser.error("use a Linux or Windows build host")
        result = build(args.root, args.series, platform, args.configuration, args.output)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
