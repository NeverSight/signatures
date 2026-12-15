"""Corroborate exported arm64 data addresses, not sizes inferred from padding."""

import re
import struct

from build_vmlinux import sha


EXPORTS = {"EXPORT_SYMBOL": "", "EXPORT_SYMBOL_GPL": "_gpl"}


def read_versions(path):
    """Require a nonempty, five-column vmlinux Module.symvers, not an nm list."""
    raw = path.read_bytes()
    versions = {}
    for line, text in enumerate(raw.decode().splitlines(), 1):
        fields = text.split("\t")
        if len(fields) != 5:
            raise ValueError(f"{path}:{line}: expected five tab-separated fields")
        crc, name, owner, kind, namespace = fields
        if (not re.fullmatch(r"0x[0-9a-fA-F]{8}", crc) or not int(crc, 16)
                or owner != "vmlinux" or kind not in EXPORTS or name in versions
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
                or not re.fullmatch(r"[A-Za-z0-9_]*", namespace)):
            raise ValueError(f"{path}:{line}: invalid or duplicate vmlinux export")
        versions[name] = int(crc, 16), kind, namespace
    if not versions:
        raise ValueError(f"{path}: empty version table")
    return versions, sha(raw)


def exported_addresses(labels, counts, versions, *, image=None, sections=None):
    """Check PREL32 triples and absolute CRCs by ordinal in the same export class."""
    if not versions:
        return {}
    addresses = {n: a for a, names in labels.items() for n in names
                 if counts[n] == 1 and (n in versions or n.startswith(
                     ("__start_", "__stop_", "__ksymtab_", "__kstrtab_", "__kstrtabns_")))}
    owners = {}
    if sections is not None:
        for section in sections.values():
            if section.name in owners:
                owners[section.name] = None
            else:
                owners[section.name] = section

    def region(name, start, end):
        if image is not None:
            return image[start:end] if 0 <= start < end <= len(image) else None
        sec = owners.get(name)
        if sec and sec.address == start and sec.address + len(sec.data) == end:
            return sec.data
        return None

    def string_at(addr, expected):
        if image is not None:
            return image.startswith(expected, addr)
        sec = owners.get("__ksymtab_strings")
        return (sec and addr >= sec.address and sec.data.startswith(expected, addr - sec.address))

    result = {}
    for kind, suffix in EXPORTS.items():
        table, crcs = "__ksymtab" + suffix, "__kcrctab" + suffix
        lo, hi, first, last = (addresses.get(prefix + name) for name in (table, crcs)
                               for prefix in ("__start_", "__stop_"))
        if (None in (lo, hi, first, last) or (lo | hi | first | last) % 4
                or not lo < hi <= first < last or hi - lo != 3 * (last - first)):
            continue
        records = region(table, lo, hi)
        checksums = region(crcs, first, last)
        if not records or not checksums:
            continue
        for name, (crc, export, namespace) in versions.items():
            if export != kind or name not in addresses:
                continue
            slot = addresses.get("__ksymtab_" + name)
            if slot is None or not lo <= slot < hi or (slot - lo) % 12:
                continue
            if struct.unpack_from("<I", checksums, (slot - lo) // 3)[0] != crc:
                continue
            # Each field is relative to its own address, including the namespace.
            value, string, space = struct.unpack_from("<iii", records, slot - lo)
            string += slot + 4
            space += slot + 8
            if (slot + value == addresses[name]
                    and string == addresses.get("__kstrtab_" + name)
                    and space == addresses.get("__kstrtabns_" + name)
                    and string_at(string, name.encode() + b"\0")
                    and string_at(space, namespace.encode() + b"\0")):
                result[addresses[name]] = {"export": name, "version": hex(crc),
                                           "class": kind, "namespace": namespace}
    return result
