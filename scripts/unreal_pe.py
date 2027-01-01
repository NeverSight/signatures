"""Read one standard PE RT_VERSION resource without loading the module."""
from __future__ import annotations

import re
import struct


def _read(stream, offset, size):
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("truncated PE")
    return data


def _image(stream):
    pe, = struct.unpack("<I", _read(stream, 60, 4))
    header = _read(stream, pe, 24)
    count, = struct.unpack_from("<H", header, 6)
    length, = struct.unpack_from("<H", header, 20)
    if header[:4] != b"PE\0\0" or not 1 <= count <= 96:
        raise ValueError("invalid PE")
    optional = _read(stream, pe + 24, length)
    magic, = struct.unpack_from("<H", optional)
    directories = {0x10B: 96, 0x20B: 112}.get(magic)
    if not directories or len(optional) < directories:
        return None
    sections = _read(stream, pe + 24 + length, 40 * count)
    return optional, directories, sections, magic == 0x20B


def _raw(stream, sections, rva, size):
    offsets = []
    for pos in range(0, len(sections), 40):
        address, available, start = struct.unpack_from("<III", sections, pos + 12)
        if address <= rva and rva + size <= address + available:
            offsets.append(start + rva - address)
    if len(offsets) != 1:
        raise ValueError("unmapped or ambiguous RVA")
    return _read(stream, offsets[0], size)


def _raw_available(stream, sections, rva, limit):
    for pos in range(0, len(sections), 40):
        address, available, start = struct.unpack_from("<III", sections, pos + 12)
        if address <= rva < address + available:
            size = min(limit, address + available - rva)
            return _read(stream, start + rva - address, size)
    raise ValueError("unmapped RVA")


def _cstring(stream, sections, rva, limit=512):
    data = _raw_available(stream, sections, rva, limit)
    end = data.find(b"\0")
    if end < 0:
        raise ValueError("unterminated PE string")
    name = data[:end]
    if not name or any(byte < 0x20 or byte > 0x7E for byte in name):
        raise ValueError("invalid PE string")
    return name.decode("ascii")


def _resource(stream):
    image = _image(stream)
    if not image:
        return None
    optional, directories, sections, _ = image
    if struct.unpack_from("<I", optional, directories - 4)[0] < 3:
        return None
    root, span = struct.unpack_from("<II", optional, directories + 16)
    if not root or not 16 <= span <= 0xFFFFFFFF - root:
        return None

    def relative(offset, size):
        if offset + size > span:
            raise ValueError("outside resource directory")
        return _raw(stream, sections, root + offset, size)

    offset = 0
    # Accept one version resource and one language. Never pick a first
    # language silently when several declarations could disagree.
    for depth in range(3):
        names, ids = struct.unpack_from("<HH", relative(offset, 16), 12)
        if not 1 <= names + ids <= 1024:
            return None
        entries = relative(offset + 16, 8 * (names + ids))
        selected = [ptr for key, ptr in struct.iter_unpack("<II", entries)
                    if depth != 0 or key == 16]
        if len(selected) != 1 or bool(selected[0] >> 31) != (depth < 2):
            return None
        offset = selected[0] & 0x7FFFFFFF
    rva, size = struct.unpack_from("<II", relative(offset, 16))
    if not 92 <= size <= 65535 or not root <= rva <= root + span - size:
        return None
    return _raw(stream, sections, rva, size)


def _blocks(data, start, stop):
    while start + 6 <= stop:
        length, units, kind = struct.unpack_from("<HHH", data, start)
        end = start + length
        if length < 8 or end > stop or kind > 1:
            raise ValueError("invalid version block")
        key_start = start + 6
        pos = key_start
        while pos + 2 <= end and data[pos:pos + 2] != b"\0\0":
            pos += 2
        key = data[key_start:pos].decode("utf-16le")
        value = (pos + 5) & ~3
        limit = value + units * (2 if kind else 1)
        if pos + 2 > end or limit > end:
            raise ValueError("invalid version value")
        yield key, data[value:limit], (limit + 3) & ~3, end
        start = (end + 3) & ~3


def _fields(data):
    (key, fixed, start, end), = _blocks(data, 0, len(data))
    if key != "VS_VERSION_INFO" or len(fixed) != 52 or fixed[:4] != b"\xbd\x04\xef\xfe":
        raise ValueError("missing fixed file info")
    minor, major, revision, patch = struct.unpack_from("<4H", fixed, 8)
    products = set()
    for key, _, a, b in _blocks(data, start, end):
        if key == "StringFileInfo":
            for _, _, c, d in _blocks(data, a, b):
                for name, value, _, _ in _blocks(data, c, d):
                    if name == "ProductVersion":
                        products.add(value.decode("utf-16le").rstrip("\0"))
    if len(products) != 1:
        return None
    return {"file_version": f"{major}.{minor}.{patch}.{revision}",
            "product_version": products.pop()}


def fields(stream):
    try:
        data = _resource(stream)
        return _fields(data) if data else None
    except (ValueError, struct.error, OverflowError):
        return None


def _exports(stream):
    image = _image(stream)
    if not image:
        return set()
    optional, directories, sections, _ = image
    if struct.unpack_from("<I", optional, directories - 4)[0] < 1:
        return set()
    root, span = struct.unpack_from("<II", optional, directories)
    if not root or not 40 <= span <= 0xFFFFFFFF - root:
        return set()
    directory = _raw(stream, sections, root, 40)
    _, _, _, _, _, _, functions, names, _, name_rvas, _ = struct.unpack(
        "<IIHHIIIIIII", directory)
    if not 0 <= functions <= 1000000 or not 0 <= names <= 1000000:
        raise ValueError("invalid export count")
    if not names:
        return set()
    table = _raw(stream, sections, name_rvas, 4 * names)
    found = set()
    for rva, in struct.iter_unpack("<I", table):
        if not rva:
            raise ValueError("empty export name RVA")
        found.add(_cstring(stream, sections, rva))
    return found


def exports(stream):
    try:
        return _exports(stream)
    except (ValueError, struct.error, OverflowError):
        return None


def _imports(stream):
    image = _image(stream)
    if not image:
        return []
    optional, directories, sections, is64 = image
    if struct.unpack_from("<I", optional, directories - 4)[0] < 2:
        return []
    root, span = struct.unpack_from("<II", optional, directories + 8)
    if not root or not 20 <= span <= 20 * 4096:
        return []
    found = []
    entry_size = 8 if is64 else 4
    ordinal_flag = 1 << 63 if is64 else 1 << 31
    for index in range(span // 20):
        descriptor = _raw(stream, sections, root + index * 20, 20)
        first, _, _, module_rva, thunk_rva = struct.unpack("<IIIII", descriptor)
        if not any((first, module_rva, thunk_rva)):
            break
        if not module_rva or not thunk_rva:
            raise ValueError("invalid import descriptor")
        module = _cstring(stream, sections, module_rva)
        lookup = first or thunk_rva
        for slot in range(1000000):
            raw = _raw(stream, sections, lookup + slot * entry_size, entry_size)
            value, = struct.unpack("<Q" if is64 else "<I", raw)
            if not value:
                break
            if value & ordinal_flag:
                name = f"Ordinal {value & 0xffff}"
            else:
                name = _cstring(stream, sections, value + 2)
            found.append({"module": module, "name": name})
        else:
            raise ValueError("unterminated import lookup table")
    return found


def imports(stream):
    try:
        return _imports(stream)
    except (ValueError, struct.error, OverflowError):
        return None


def classify(info, series):
    if not info:
        return {"status": "unknown"}
    match = re.fullmatch(r"\+\+UE([45])\+Release-\1\.(\d{1,3})-CL-(\d{1,10})",
                         info["product_version"])
    if not match:
        return {"status": "unknown"}
    label = f"{match[1]}.{match[2]}"
    if not info["file_version"].startswith(label + "."):
        return {"status": "conflict", "module": info}
    if label not in series:
        return {"status": "unknown", "module": info}
    return {"status": "module_declaration", "series": label, "module": info}
