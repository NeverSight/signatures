#!/usr/bin/env python3
"""Generate linked Linux rbtree candidates from matching text and symbol inputs."""

import argparse
import binascii
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import subprocess


NAMES = {"rb_first", "rb_last", "rb_next", "rb_prev",
         "rb_first_postorder", "rb_next_postorder"}
TARGETS = {"EM_AARCH64": "arm/64", "EM_X86_64": "x86/64", "EM_386": "x86/32"}

MIN_STATED = 16
LEADING = 32
MAX_CRC = 255
REVERSE = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def crc16(data):
    # Reflected CCITT, complemented in byte-stream order. Use the C loop
    # for the many distinct CRC windows behind shared kernel prologues.
    crc = binascii.crc_hqx(data.translate(REVERSE), 0xffff) ^ 0xffff
    return REVERSE[crc >> 8] << 8 | REVERSE[crc & 255]


def linked_pattern(body, names, *, literal=False):
    if not MIN_STATED <= len(body) <= 0xffffffff:
        raise ValueError(f"unsupported length for {names}: {len(body)}")
    window = b"" if literal else body[LEADING:LEADING + MAX_CRC]
    tail = body[LEADING + len(window):]
    row = (f"{body[:LEADING].hex().upper()} {len(window):02X} {crc16(window):04X} "
           f"{len(body):04X}" + "".join(f" :0000 {name}" for name in sorted(names)))
    return row + (" " + tail.hex().upper() if tail else "")


def pattern(body, name):
    # The original six-helper audit only checks a fixed prefix and CRC.
    if not LEADING <= len(body) <= LEADING + MAX_CRC:
        raise ValueError(f"unsupported length for {name}: {len(body)}")
    return linked_pattern(body, [name])


def functions(lines, base, size, *, check_only=False):
    # llvm-nm -S supplies the ELF size. In a stripped image retain the
    # complete linked interval up to the next symbol, including alignment.
    names = {}
    starts = set()
    for line in lines:
        cols = line.split()
        if len(cols) not in (3, 4) or cols[-2] not in ("t", "T", "W", "w"):
            continue
        start = int(cols[0], 16) - base
        if not 0 <= start < size:
            continue
        starts.add(start)
        name = cols[-1]
        if name in NAMES:
            if name in names:
                raise ValueError(f"duplicate symbol: {name}")
            names[name] = (start, int(cols[1], 16) if len(cols) == 4 else None)
    if not check_only and NAMES != names.keys():
        raise ValueError(f"missing symbols: {sorted(NAMES - names.keys())}")
    bounds = {}
    for name, (start, length) in names.items():
        end = (start + length if length is not None else
               min((x for x in starts if x > start), default=None))
        if end is None or not start < end <= size:
            raise ValueError(f"unbounded symbol: {name}")
        bounds[name] = (start, end)
    return bounds


def sample(path, symbols, *, check_only=False):
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as stream:
        if stream.read(4) == b"\x7fELF":
            elf = ELFFile(stream)
            target = TARGETS[elf["e_machine"]]
            section = elf.get_section_by_name(".text")
            if not elf.little_endian or not section or not section["sh_flags"] & 4:
                raise ValueError(f"expected executable little-endian .text: {path}")
            text = section.data()
            base = section["sh_addr"]
        else:
            stream.seek(0)
            text = stream.read()
            if text[56:60] != b"ARM\x64" or symbols == "-":
                raise ValueError("raw input requires an arm64 Image and offset map")
            target, base = "arm/64", 0
    if symbols == "-":
        data = subprocess.check_output(["llvm-nm", "-S", "--defined-only", path])
    else:
        data = Path(symbols).read_bytes()
    bounds = functions(data.decode().splitlines(), base, len(text), check_only=check_only)
    return target, text, bounds


def collisions(patterns, text, bounds):
    # Check every possible start, not just the named functions. A prefix
    # match is also ambiguous if a shorter record matches a longer body.
    for body, name in patterns.items():
        start = text.find(body[:32])
        while start >= 0:
            end = start + len(body)
            if (end <= len(text) and (start, end) != bounds.get(name)
                    and crc16(text[start + 32:end]) == crc16(body[32:])):
                yield body
                break
            start = text.find(body[:32], start + 1)


def build(sources, checks, output):
    samples = defaultdict(dict)
    for label, path, symbols in sources:
        target, text, bounds = sample(Path(path), symbols)
        if label in samples[target]:
            raise ValueError(f"duplicate input: {label}")
        samples[target][label] = (text, bounds)
    audit = defaultdict(dict)
    for label, path, symbols in checks:
        target, text, bounds = sample(Path(path), symbols, check_only=True)
        if target not in samples or label in samples[target] or label in audit[target]:
            raise ValueError(f"unpaired or duplicate validation input: {label}")
        audit[target][label] = (text, bounds)
    for target, inputs in samples.items():
        patterns = {}
        records = {}
        for label, (text, bounds) in inputs.items():
            rows = []
            for name, (start, end) in sorted(bounds.items()):
                body = text[start:end]
                if patterns.setdefault(body, name) != name:
                    raise ValueError(f"conflicting names for {name}")
                rows.append(pattern(body, name))
            records[label] = {"text_sha256": hashlib.sha256(text).hexdigest(),
                              "patterns": rows}
        rejected = {pattern(body, patterns[body])
                    for text, bounds in (inputs | audit[target]).values()
                    for body in collisions(patterns, text, bounds)}
        for entry in records.values():
            rows = entry["patterns"]
            entry["patterns"] = [row for row in rows if row not in rejected]
            entry["ambiguous"] = [row.split()[-1] for row in rows if row in rejected]
        dest = output / target
        dest.mkdir(parents=True, exist_ok=True)
        lines = sorted({row for entry in records.values() for row in entry["patterns"]})
        (dest / "rbtree.pat").write_text("\n".join(lines + ["---", ""]))
        (dest / "rbtree.sources.json").write_text(
            json.dumps({"sources": records, "checks": {
                label: hashlib.sha256(text).hexdigest()
                for label, (text, _) in audit[target].items()
            }}, indent=2, sort_keys=True) + "\n")
        print(f"{target}: {len(inputs)} builds, {len(lines)} unique candidates")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", nargs=3, required=True,
                        metavar=("BUILD", "BINARY", "SYSTEM_MAP_OR_DASH"))
    parser.add_argument("--check", action="append", nargs=3, default=[],
                        metavar=("BUILD", "BINARY", "SYSTEM_MAP_OR_DASH"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    build(args.source, args.check, args.output)
