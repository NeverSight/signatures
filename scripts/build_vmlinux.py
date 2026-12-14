#!/usr/bin/env python3
"""Inventory linked kernel functions and emit collision-checked NeverD patterns."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct

from build_linux_kernel import LEADING, MAX_CRC, MIN_STATED, TARGETS, crc16, linked_pattern


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        hasher = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
        return hasher.hexdigest()


@dataclass
class Section:
    name: str
    address: int
    data: bytes


@dataclass
class Source:
    label: str
    target: str
    sections: dict
    functions: dict
    cfi: tuple
    metadata: dict


def symbols(elf, sections):
    # Read fixed-width ELF records without materializing millions of mapping
    # symbols. Only STT_FUNC owns a function; a text label is not a boundary.
    table = elf.get_section_by_name(".symtab")
    if not table or table["sh_type"] != "SHT_SYMTAB":
        raise ValueError("expected an unstripped vmlinux with .symtab")
    names = elf.get_section(table["sh_link"])
    record = struct.Struct("<IBBHQQ" if elf.elfclass == 64 else "<IIIBBH")
    if (names["sh_type"] != "SHT_STRTAB" or table["sh_entsize"] != record.size
            or table["sh_size"] % record.size):
        raise ValueError("invalid symbol table layout")
    strings = names.data()
    functions = defaultdict(set)
    markers = {}
    release = None
    for entry in record.iter_unpack(table.data()):
        if elf.elfclass == 64:
            offset, info, _, idx, address, size = entry
        else:
            offset, address, size, info, _, idx = entry
        if idx not in sections:
            # Read the actual kernel banner, not a release inferred from the file
            # name, a format string, or an unrelated string in a debug section.
            if idx and strings.startswith(b"linux_banner\0", offset):
                if idx >= elf.num_sections():
                    raise ValueError("invalid linux_banner section")
                owner = elf.get_section(idx)
                start = address - owner["sh_addr"]
                if not 0 <= start < start + size <= owner["sh_size"]:
                    raise ValueError("linux_banner outside section")
                banner = owner.data()[start:start + size]
                match = re.match(rb"Linux version ([0-9][!-~]*) ", banner)
                if not match or not banner.endswith(b"\0"):
                    raise ValueError("invalid linux_banner")
                release = match[1].decode("ascii")
            continue
        if offset >= len(strings):
            raise ValueError("symbol string outside .strtab")
        if info & 15 != 2 and not strings.startswith(b"__cfi_jt_", offset):
            continue
        end = strings.find(b"\0", offset)
        if end < 0:
            raise ValueError("unterminated symbol name")
        name = strings[offset:end].decode()
        if name in ("__cfi_jt_start", "__cfi_jt_end"):
            if markers.setdefault(name, address) != address:
                raise ValueError(f"conflicting {name}")
        if info & 15 != 2:
            continue
        section = sections[idx]
        start = address - section.address
        if not (0 <= start <= start + size <= len(section.data)):
            raise ValueError(f"function outside {section.name}: {name}")
        if not name or not name.isprintable() or any(c.isspace() for c in name):
            raise ValueError(f"invalid function name: {name!r}")
        functions[idx, start, size].add(name)
    if not functions:
        raise ValueError("no executable function symbols")
    if markers and (len(markers) != 2 or markers["__cfi_jt_start"] > markers["__cfi_jt_end"]):
        raise ValueError("incomplete CFI jump table bounds")
    cfi = (markers.get("__cfi_jt_start", 0), markers.get("__cfi_jt_end", 0))
    return functions, cfi, release


@dataclass
class BuildNote:
    build_id: str
    address: int
    data: bytes


def build_note(elf):
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_NOTE":
            continue
        for note in section.iter_notes():
            if note["n_name"] == "GNU" and note["n_type"] == "NT_GNU_BUILD_ID":
                pos = note["n_offset"] - section["sh_offset"]
                return BuildNote(note["n_desc"], section["sh_addr"] + pos,
                                 section.data()[pos:pos + note["n_size"]])
    return None


def check_image(image, target, sections, note):
    by_name = {s.name: s for s in sections.values()}
    with image.open("rb") as stream:
        if stream.read(4) == b"\x7fELF":
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(stream)
            if not elf.little_endian or TARGETS.get(elf["e_machine"]) != target:
                raise ValueError(f"image target mismatch: {image}")
            if note:
                paired = build_note(elf)
                if not paired or paired.build_id != note.build_id:
                    raise ValueError(f"build ID mismatch: {image}")
            for name, section in by_name.items():
                other = elf.get_section_by_name(name)
                if (not other or other["sh_flags"] & 6 != 6 or
                        other["sh_addr"] != section.address or other.data() != section.data):
                    raise ValueError(f"{name} mismatch: {image}")
        else:
            stream.seek(0)
            data = stream.read()
            if target != "arm/64" or data[56:60] != b"ARM\x64" or ".head.text" not in by_name:
                raise ValueError(f"expected arm64 Image: {image}")
            base = by_name[".head.text"].address
            if note and (note.address < base or not data.startswith(note.data, note.address - base)):
                raise ValueError(f"build ID mismatch: {image}")
            for name, section in by_name.items():
                start = section.address - base
                if start < 0 or not data.startswith(section.data, start):
                    raise ValueError(f"{name} mismatch: {image}")


def load(label, path, image):
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as stream:
        elf = ELFFile(stream)
        target = TARGETS.get(elf["e_machine"])
        if (not target or not elf.little_endian or elf.elfclass != int(target.split("/")[1])
                or elf["e_type"] not in ("ET_DYN", "ET_EXEC")):
            raise ValueError(f"expected a supported linked little-endian ELF: {path}")
        sections = {i: Section(s.name, s["sh_addr"], s.data())
                    for i, s in enumerate(elf.iter_sections())
                    if s["sh_flags"] & 6 == 6 and s["sh_type"] == "SHT_PROGBITS"}
        if len({s.name for s in sections.values()}) != len(sections):
            raise ValueError(f"duplicate executable sections: {path}")
        functions, cfi, release = symbols(elf, sections)
        note = build_note(elf)
    if image:
        check_image(image, target, sections, note)
    meta = {"build_id": note.build_id if note else None, "release": release,
            "vmlinux_sha256": digest(path), "image_sha256": digest(image) if image else None,
            "sections": {s.name: sha(s.data) for s in sections.values()},
            "function_symbols": sum(map(len, functions.values())), "extents": len(functions)}
    if target == "arm/64":
        # arm64 boot protocol, flags bits 1:2. Zero means unspecified.
        head = next((s.data for s in sections.values() if s.name == ".head.text"), b"")
        if head[56:60] == b"ARM\x64":
            meta["page_size"] = (None, 4096, 16384, 65536)[(head[24] >> 1) & 3]
    return Source(label, target, sections, functions, cfi, meta)


def reason(source, address, size):
    if not size:
        return "zero_size"
    if source.target == "arm/64" and (address | size) & 3:
        return "unaligned"
    # Older Clang CFI stubs can claim the size of an entire jump table
    # even though the next stub starts eight bytes later.
    lo, hi = source.cfi
    if lo < hi and address < hi and address + size > lo:
        return "cfi_table"
    if size < MIN_STATED:
        return "short"
    return None


def collect_names(claims, body, names):
    if body in claims:
        claims[body].intersection_update(names)
    else:
        claims[body] = set(names)


def conflicting_patterns(bodies, regions):
    # Test the compact PAT predicate at every byte, not just at symbol starts.
    # Literal-tail promotion below is strictly stronger than this audit.
    # The first 16 bytes index possible prefix widths. A common prologue
    # requires one CRC per window length, not one per function.
    widths = defaultdict(set)
    windows = defaultdict(set)
    buckets = defaultdict(list)
    for body in bodies:
        lead = body[:LEADING]
        window = body[LEADING:LEADING + MAX_CRC]
        widths[lead[:MIN_STATED]].add(len(lead))
        windows[lead].add(len(window))
        buckets[lead, len(window), crc16(window)].append(body)
    rejected, promote = set(), set()
    for text, bounds in regions:
        for pos in range(len(text) - MIN_STATED + 1):
            sizes = widths.get(text[pos:pos + MIN_STATED])
            if not sizes:
                continue
            for width in sizes:
                lead = text[pos:pos + width]
                if len(lead) != width:
                    continue
                after = pos + width
                for count in windows.get(lead, ()):
                    if after + count > len(text):
                        continue
                    crc = crc16(text[after:after + count])
                    for body in buckets.get((lead, count, crc), ()):
                        if not text.startswith(body[width + count:], after + count):
                            continue
                        if not text.startswith(body, pos):
                            # A CRC-only collision can be resolved without weakening the
                            # predicate: store the complete window as literal bytes.
                            promote.add(body)
                        elif (pos, len(body)) not in bounds:
                            rejected.add(body)
    return rejected, promote - rejected


def inventory(sources):
    claims = {}
    regions = []
    for source in sources:
        valid = defaultdict(set)
        for (idx, start, size), names in source.functions.items():
            section = source.sections[idx]
            if reason(source, section.address + start, size) is None:
                collect_names(claims, section.data[start:start + size], names)
                valid[idx].add((start, size))
        for idx, section in source.sections.items():
            regions.append((section.data, valid[idx]))
    print(f"Checking {len(claims)} distinct linked bodies", flush=True)
    collisions, promote = conflicting_patterns(
        (body for body, names in claims.items() if names), regions)
    print(f"Requiring literal bytes for {len(promote)} CRC collisions", flush=True)
    return claims, collisions, promote


def vmlinux_pattern(body, names, shared_leads, promote):
    # With a common prologue and no literal tail, a 16-bit CRC alone
    # distinguishes the remaining instructions from another linked build.
    literal = body in promote or (
        LEADING < len(body) <= LEADING + MAX_CRC and body[:LEADING] in shared_leads)
    return linked_pattern(body, names, literal=literal)


def emit(source, claims, collisions, shared_leads, promote, existing, emitted, output, audit):
    counts = Counter()
    rows = []
    promoted = 0
    with gzip.open(audit / f"{source.label}.tsv.gz", "wt", encoding="utf-8", compresslevel=1) as log:
        print("section\tva\tsize\tsha256\tstatus\tnames", file=log)
        for (idx, start, size), names in sorted(source.functions.items()):
            section = source.sections[idx]
            address = section.address + start
            body = section.data[start:start + size]
            status = reason(source, address, size)
            if status is None:
                if not claims[body]:
                    status = "name_conflict"
                elif body in collisions:
                    status = "collision"
                elif body in emitted:
                    status = "shared"
                else:
                    if linked_pattern(body, claims[body]) in existing:
                        if body in promote:
                            raise ValueError("CRC collision in base rbtree pack")
                        status = "existing"
                    else:
                        status = "emitted"
                        rows.append(vmlinux_pattern(body, claims[body], shared_leads, promote))
                        promoted += body in promote
                        emitted.add(body)
            counts[status] += 1
            print(section.name, f"{address:x}", size, sha(body) if size else "-", status,
                  json.dumps(sorted(names), separators=(",", ":")), sep="\t", file=log)
    meta = source.metadata
    meta["status"] = dict(counts)
    meta["crc_promotions"] = promoted
    if rows:
        pack = output / f"vmlinux-{source.label}.pat"
        pack.write_bytes(("\n".join(sorted(rows)) + "\n---\n").encode())
        meta.update(file=pack.name, sha256=digest(pack), bytes=pack.stat().st_size)
    print(source.label, dict(counts), flush=True)


def build(sources, output, audit):
    targets = defaultdict(list)
    seen = set()
    for label, path, image in sorted(sources):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", label) or label in seen:
            raise ValueError(f"invalid or duplicate source label: {label}")
        seen.add(label)
        source = load(label, Path(path), None if image == "-" else Path(image))
        print(f"{label}: {source.target}, {len(source.functions)} extents", flush=True)
        targets[source.target].append(source)
    audit.mkdir(parents=True, exist_ok=True)
    for target, inputs in targets.items():
        dest = output / target
        if any(dest.glob("vmlinux-*.pat")):
            raise ValueError(f"regenerate into a clean directory: {dest}")
        dest.mkdir(parents=True, exist_ok=True)
        base = Path(__file__).resolve().parents[1] / "linux-kernel" / target / "rbtree.pat"
        existing = set(base.read_text().splitlines())
        claims, collisions, promote = inventory(inputs)
        leads = Counter(body[:LEADING] for body in claims if len(body) >= LEADING)
        shared_leads = {lead for lead, uses in leads.items() if uses > 1}
        emitted = set()
        for source in inputs:
            emit(source, claims, collisions, shared_leads, promote, existing, emitted, dest, audit)
        report = {"target": target, "rbtree_sha256": digest(base),
                  "patterns": len(emitted), "sources": {s.label: s.metadata for s in inputs}}
        (dest / "vmlinux.sources.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        del claims, emitted, collisions, leads, shared_leads, promote


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", nargs=3, required=True,
                        metavar=("LABEL", "VMLINUX", "IMAGE_OR_DASH"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--audit", required=True, type=Path)
    args = parser.parse_args()
    build(args.source, args.output, args.audit)
