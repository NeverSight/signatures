"""The names COFF, ELF and Mach-O objects and archives define in code sections.

neverd-sigmaker writes a line only for the functions its rules accept, so its
output cannot say which routines a library holds; the symbol tables can.  This
reads them directly: regular and /bigobj COFF objects, ELF relocatable objects
of either class and byte order, and Mach-O objects of either class and byte
order, alone or in an archive.  Import objects and link-time-code-generation
objects hold no machine code and are passed over.
"""

from __future__ import annotations

import struct
from pathlib import Path

ARCHIVE_MAGIC = b"!<arch>\n"
# The ClassID of an ANON_OBJECT_HEADER_BIGOBJ.
BIGOBJ_CLASS_ID = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SYM_CLASS_LABEL = 6

ELF_MAGIC = b"\x7fELF"
SHT_SYMTAB = 2
SHF_EXECINSTR = 0x4
STT_FUNC = 2
STT_GNU_IFUNC = 10

MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xcf\xfa\xed\xfe": ("<", True),
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xfe\xed\xfa\xcf": (">", True),
}
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
MH_OBJECT = 0x1
N_STAB = 0xE0
N_TYPE = 0x0E
N_SECT = 0x0E
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400


def archive_members(data: bytes):
    """The bytes of each member of an archive, linker and name members skipped."""

    offset = len(ARCHIVE_MAGIC)
    while offset + 60 <= len(data):
        header = data[offset : offset + 60]
        if header[58:60] != b"`\n":
            raise ValueError(f"archive member header at {offset:#x} is malformed")
        name = header[:16].rstrip()
        size = int(header[48:58].decode("ascii").strip())
        if size < 0 or offset + 60 + size > len(data):
            raise ValueError(f"archive member at {offset:#x} is truncated")
        body = data[offset + 60 : offset + 60 + size]
        if name.startswith(b"#1/"):
            # BSD ar prefixes the object with its padded, extended filename.
            length = int(name[3:])
            if length <= 0 or length > len(body):
                raise ValueError(f"archive member name at {offset:#x} is malformed")
            name, body = body[:length].rstrip(b"\x00"), body[length:]
        # "/" and "//" are the linker and long-name members, "/<ECSYMBOLS>/"
        # the ARM64EC symbol map, "/SYM64/" GNU ar's 64-bit symbol table;
        # "/123" is a member with a long name.
        if (name not in (b"/", b"//", b"/SYM64/") and not name.startswith(b"/<")
                and name.rstrip(b"/") not in (b"__.SYMDEF", b"__.SYMDEF SORTED",
                                              b"__.SYMDEF_64", b"__.SYMDEF_64 SORTED")):
            yield body
        offset += 60 + size + (size & 1)


def elf_object_symbols(data: bytes) -> set[str]:
    """The function names one ELF object defines in its executable sections."""

    if len(data) < 52:
        return set()
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    if wide:
        (shoff,) = struct.unpack_from(order + "Q", data, 40)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 58)
    else:
        (shoff,) = struct.unpack_from(order + "I", data, 32)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 46)
    sections = []
    for index in range(shnum):
        header = shoff + index * shentsize
        if header + shentsize > len(data):
            raise ValueError("section table runs past the object")
        if wide:
            _, kind, flags, _, offset, size, link, _, _, entsize = struct.unpack_from(
                order + "IIQQQQIIQQ", data, header)
        else:
            _, kind, flags, _, offset, size, link, _, _, entsize = struct.unpack_from(
                order + "IIIIIIIIII", data, header)
        sections.append((kind, flags, offset, size, link, entsize))

    names = set()
    for kind, _, offset, size, link, entsize in sections:
        if kind != SHT_SYMTAB or not entsize:
            continue
        strings = sections[link][2]
        for entry in range(offset, offset + size - entsize + 1, entsize):
            if wide:
                name, info, _, shndx = struct.unpack_from(order + "IBBH", data, entry)
            else:
                name, _, _, info, _, shndx = struct.unpack_from(order + "IIIBBH", data, entry)
            if info & 0xF not in (STT_FUNC, STT_GNU_IFUNC) or not 0 < shndx < len(sections):
                continue
            if not sections[shndx][1] & SHF_EXECINSTR:
                continue
            end = data.find(b"\x00", strings + name)
            text = data[strings + name : end if end >= 0 else len(data)].decode(
                "utf-8", errors="replace")
            if text:
                names.add(text)
    return names


def macho_object_symbols(data: bytes) -> set[str]:
    """The names one Mach-O object defines in executable sections."""

    order, wide = MACHO_MAGICS[data[:4]]
    header_size = 32 if wide else 28
    if len(data) < header_size:
        return set()
    _, _, filetype, ncmds, sizeofcmds = struct.unpack_from(order + "IIIII", data, 4)
    if filetype != MH_OBJECT:
        return set()
    if header_size + sizeofcmds > len(data):
        raise ValueError("load command table runs past the object")

    executable = set()
    symtab = None
    ordinal = 1
    at = header_size
    for _ in range(ncmds):
        if at + 8 > len(data):
            raise ValueError("load command table runs past the object")
        command, size = struct.unpack_from(order + "II", data, at)
        if size < 8 or at + size > len(data):
            raise ValueError("load command lies outside the object")
        if command in (LC_SEGMENT, LC_SEGMENT_64):
            if command == LC_SEGMENT_64 and wide and size >= 72:
                count = struct.unpack_from(order + "I", data, at + 64)[0]
                section_at, section_size, flags_at = at + 72, 80, 64
            elif command == LC_SEGMENT and not wide and size >= 56:
                count = struct.unpack_from(order + "I", data, at + 48)[0]
                section_at, section_size, flags_at = at + 56, 68, 56
            else:
                count = 0
            for index in range(count):
                header = section_at + index * section_size
                if header + section_size > at + size:
                    raise ValueError("section table runs past its segment command")
                flags = struct.unpack_from(order + "I", data, header + flags_at)[0]
                if flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS):
                    executable.add(ordinal)
                ordinal += 1
        elif command == LC_SYMTAB:
            if size < 24:
                raise ValueError("truncated Mach-O symbol-table command")
            symtab = struct.unpack_from(order + "IIII", data, at + 8)
        at += size

    if symtab is None:
        return set()
    symoff, count, stroff, strsize = symtab
    width = 16 if wide else 12
    if symoff > len(data) or count > (len(data) - symoff) // width:
        raise ValueError("symbol table runs past the object")
    if stroff > len(data) or strsize > len(data) - stroff:
        raise ValueError("string table runs past the object")

    names = set()
    for index in range(count):
        entry = symoff + index * width
        name_offset, kind, section = struct.unpack_from(order + "IBB", data, entry)
        if (not name_offset or kind & N_STAB or (kind & N_TYPE) != N_SECT
                or section not in executable):
            continue
        if name_offset >= strsize:
            raise ValueError("symbol name lies outside the string table")
        start = stroff + name_offset
        end = data.find(b"\x00", start, stroff + strsize)
        text = data[start:end if end >= 0 else stroff + strsize].decode(
            "utf-8", errors="replace")
        if text:
            names.add(text)
    return names


def object_symbols(data: bytes) -> set[str]:
    """The names one object defines in its code sections."""

    if data[:4] == ELF_MAGIC:
        return elf_object_symbols(data)
    if data[:4] in MACHO_MAGICS:
        return macho_object_symbols(data)
    if len(data) < 20:
        return set()
    if data[:4] == b"\x00\x00\xff\xff":
        # An import object, a link-time-code-generation object, or /bigobj.
        if len(data) < 56 or data[12:28] != BIGOBJ_CLASS_ID:
            return set()
        (sections, symbol_table, symbols) = struct.unpack_from("<III", data, 44)
        section_headers, record, section_field = 56, 20, "<i"
    else:
        (sections, _, symbol_table, symbols, optional) = struct.unpack_from("<HIIIH", data, 2)
        section_headers, record, section_field = 20 + optional, 18, "<h"

    code = set()
    for index in range(sections):
        header = section_headers + 40 * index
        if header + 40 > len(data):
            raise ValueError("section table runs past the object")
        (characteristics,) = struct.unpack_from("<I", data, header + 36)
        if characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE):
            code.add(index + 1)

    strings = symbol_table + record * symbols
    names = set()
    index = 0
    while index < symbols:
        entry = symbol_table + record * index
        if entry + record > len(data):
            raise ValueError("symbol table runs past the object")
        raw = data[entry : entry + 8]
        (section,) = struct.unpack_from(section_field, data, entry + 12)
        storage, auxiliary = data[entry + record - 2], data[entry + record - 1]
        index += 1 + auxiliary
        if section not in code or storage not in (
            IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_LABEL
        ):
            continue
        if raw[:4] == b"\x00\x00\x00\x00":
            (offset,) = struct.unpack_from("<I", raw, 4)
            end = data.find(b"\x00", strings + offset)
            name = data[strings + offset : end if end >= 0 else len(data)]
        else:
            name = raw.rstrip(b"\x00")
        text = name.decode("utf-8", errors="replace")
        # A section's own symbol names the section, not code in it.
        if text and not text.startswith("."):
            names.add(text)
    return names


def code_symbols(path: Path) -> set[str]:
    """The names a library or object file defines in its code sections."""

    data = path.read_bytes()
    if data.startswith(ARCHIVE_MAGIC):
        names: set[str] = set()
        for member in archive_members(data):
            names |= object_symbols(member)
        return names
    return object_symbols(data)


def elf_object_names(data: bytes) -> set[str]:
    """Every named symbol in one ELF object's symbol tables."""

    if len(data) < 52:
        return set()
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    if wide:
        (shoff,) = struct.unpack_from(order + "Q", data, 40)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 58)
    else:
        (shoff,) = struct.unpack_from(order + "I", data, 32)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 46)
    sections = []
    for index in range(shnum):
        header = shoff + index * shentsize
        if header + shentsize > len(data):
            raise ValueError("section table runs past the object")
        if wide:
            _, kind, _, _, offset, size, link, _, _, entsize = struct.unpack_from(
                order + "IIQQQQIIQQ", data, header)
        else:
            _, kind, _, _, offset, size, link, _, _, entsize = struct.unpack_from(
                order + "IIIIIIIIII", data, header)
        sections.append((kind, offset, size, link, entsize))

    names = set()
    for kind, offset, size, link, entsize in sections:
        if kind != SHT_SYMTAB or not entsize or link >= len(sections):
            continue
        strings = sections[link][1]
        for entry in range(offset, offset + size - entsize + 1, entsize):
            if wide:
                (name,) = struct.unpack_from(order + "I", data, entry)
            else:
                (name,) = struct.unpack_from(order + "I", data, entry)
            if not name:
                continue
            end = data.find(b"\x00", strings + name)
            text = data[strings + name : end if end >= 0 else len(data)].decode(
                "utf-8", errors="replace")
            if text:
                names.add(text)
    return names


def macho_object_names(data: bytes) -> set[str]:
    """Every named symbol in one Mach-O object's symbol table."""

    order, wide = MACHO_MAGICS[data[:4]]
    header_size = 32 if wide else 28
    if len(data) < header_size:
        return set()
    _, _, filetype, ncmds, sizeofcmds = struct.unpack_from(order + "IIIII", data, 4)
    if filetype != MH_OBJECT or header_size + sizeofcmds > len(data):
        return set()
    symtab = None
    at = header_size
    for _ in range(ncmds):
        if at + 8 > len(data):
            raise ValueError("load command table runs past the object")
        command, size = struct.unpack_from(order + "II", data, at)
        if size < 8 or at + size > len(data):
            raise ValueError("load command lies outside the object")
        if command == LC_SYMTAB:
            if size < 24:
                raise ValueError("truncated Mach-O symbol-table command")
            symtab = struct.unpack_from(order + "IIII", data, at + 8)
        at += size
    if symtab is None:
        return set()
    symoff, count, stroff, strsize = symtab
    width = 16 if wide else 12
    if symoff > len(data) or count > (len(data) - symoff) // width:
        raise ValueError("symbol table runs past the object")
    if stroff > len(data) or strsize > len(data) - stroff:
        raise ValueError("string table runs past the object")
    names = set()
    for index in range(count):
        entry = symoff + index * width
        name_offset, kind = struct.unpack_from(order + "IB", data, entry)
        if not name_offset or kind & N_STAB:
            continue
        if name_offset >= strsize:
            raise ValueError("symbol name lies outside the string table")
        start = stroff + name_offset
        end = data.find(b"\x00", start, stroff + strsize)
        text = data[start:end if end >= 0 else stroff + strsize].decode(
            "utf-8", errors="replace")
        if text:
            names.add(text)
    return names


def object_names(data: bytes) -> set[str]:
    """Every named symbol in one object, including undefined references."""

    if data[:4] == ELF_MAGIC:
        return elf_object_names(data)
    if data[:4] in MACHO_MAGICS:
        return macho_object_names(data)
    if len(data) < 20:
        return set()
    if data[:4] == b"\x00\x00\xff\xff":
        if len(data) < 56 or data[12:28] != BIGOBJ_CLASS_ID:
            return set()
        (_, symbol_table, symbols) = struct.unpack_from("<III", data, 44)
        record = 20
    else:
        (_, _, symbol_table, symbols, optional) = struct.unpack_from("<HIIIH", data, 2)
        record = 18
        if 20 + optional > len(data):
            raise ValueError("optional header runs past the object")
    strings = symbol_table + record * symbols
    if symbol_table > len(data) or strings > len(data):
        raise ValueError("symbol table runs past the object")
    names = set()
    index = 0
    while index < symbols:
        entry = symbol_table + record * index
        if entry + record > len(data):
            raise ValueError("symbol table runs past the object")
        raw = data[entry : entry + 8]
        auxiliary = data[entry + record - 1]
        index += 1 + auxiliary
        if raw[:4] == b"\x00\x00\x00\x00":
            (offset,) = struct.unpack_from("<I", raw, 4)
            end = data.find(b"\x00", strings + offset)
            name = data[strings + offset : end if end >= 0 else len(data)]
        else:
            name = raw.rstrip(b"\x00")
        text = name.decode("utf-8", errors="replace")
        if text and not text.startswith("."):
            names.add(text)
    return names


def symbol_names(path: Path) -> set[str]:
    """Every named symbol in a library or object, including references."""

    data = path.read_bytes()
    if data.startswith(ARCHIVE_MAGIC):
        names: set[str] = set()
        for member in archive_members(data):
            names |= object_names(member)
        return names
    return object_names(data)
