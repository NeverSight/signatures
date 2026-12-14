"""Prove named arm64 address materializations in private Image profiles."""

from bisect import bisect_right
from collections import Counter, defaultdict
import re
import struct

from build_vmlinux import reason, sha


def branch_target(pc, word):
    # A64 B and BL carry a signed displacement in instruction words.
    if word & 0x7c000000 != 0x14000000:
        return None
    value = word & 0x03ffffff
    return pc + 4 * ((value ^ 0x02000000) - 0x02000000)


def read_reference_map(image, path):
    """Unlike the text map, these are linked VAs: data can hold absolute addresses."""
    raw = path.read_bytes()
    labels = defaultdict(set)
    base = None
    for i, line in enumerate(raw.decode().splitlines(), 1):
        fields = line.split()
        if (len(fields) != 3 or not re.fullmatch("[0-9a-fA-F]{1,16}", fields[0])
                or not fields[2].isprintable()):
            raise ValueError(f"{path}:{i}: expected hex VA, kind and name")
        va, kind, name = int(fields[0], 16), fields[1], fields[2]
        if i == 1:
            if (kind not in ("t", "T") or name != "_text" or va % 4096 or
                    va + len(image.data) > 1 << 64):
                raise ValueError(f"{path}: expected page-aligned _text VA first")
            base = va
            continue
        offset = va - base
        if (kind not in ("r", "R", "d", "D", "v", "V") or name == "_text" or
                not 0 <= offset < len(image.data) or name in labels[offset]):
            raise ValueError(f"{path}:{i}: invalid or repeated Image data label")
        labels[offset].add(name)
    banners = [a for a, ns in labels.items() if "linux_banner" in ns]
    if len(banners) != 1 or not image.data.startswith(b"Linux version ", banners[0]):
        raise ValueError(f"{path}: expected a unique linux_banner in this Image")
    return ReferenceIndex.from_image(image, base, labels), sha(raw)


def unique(labels, counts):
    return {a: name for a, ns in labels.items() if len(ns) == 1
            for name in ns if counts[name] == 1}


class ReferenceIndex:
    """All coordinates are donor VAs or Image offsets, never a mix of the two."""

    def __init__(self, labels, text, counts, cfi, bias):
        self.bias = bias
        self.cfi = cfi
        self.starts = sorted(labels)
        self.data = unique(labels, counts)
        self.text = unique(text, counts)
        self.objects = {}
        self.slots = {}

    def add_object(self, start, data, pos, size):
        # Zero-filled objects of different sizes can occupy exactly the same
        # interval up to the next label. Alignment bytes are not evidence.
        if data.count(0, pos, pos + size) != size:
            self.objects[start] = data, pos, size

    @classmethod
    def from_image(cls, image, base, labels):
        counts = Counter(n for group in (labels, image.names)
                         for ns in group.values() for n in ns)
        bounds = {}
        for a, ns in image.names.items():
            for name in ns:
                if name in ("__cfi_jt_start", "__cfi_jt_end") and counts[name] == 1:
                    bounds[name] = a
        cfi = bounds.get("__cfi_jt_start", 0), bounds.get("__cfi_jt_end", 0)
        if len(bounds) != 2:
            cfi = (0, 0)
        index = cls(labels, image.names, counts, cfi, base)
        for a, end in zip(index.starts, index.starts[1:]):
            if a in index.data and a not in image.names:
                index.add_object(a, image.data, a, end - a)
        starts = sorted(image.names)
        for a, end in zip(starts, starts[1:]):
            if a in index.text and cfi[0] <= a < end <= cfi[1] and end == a + 8:
                index.slots[a] = image.data, a
        return index

    @classmethod
    def from_source(cls, source):
        sections, symbols = source.objects
        labels = defaultdict(set)
        counts = Counter()
        sizes = {}
        for idx, pos, size, name in symbols:
            section = sections[idx]
            a = section.address + pos
            labels[a].add(name)
            counts[name] += 1
            if size and (a not in sizes or size > sizes[a][2]):
                sizes[a] = section.data, pos, size
        text = defaultdict(set)
        mapped = {}
        lo, hi = source.cfi
        for (idx, pos, size), names in source.functions.items():
            section = source.sections[idx]
            a = section.address + pos
            text[a].update(names)
            counts.update(names)
            if size >= 8 and lo <= a and a + 8 <= hi and section.is_code(pos, 8):
                mapped[a] = section.data, pos
            elif reason(source, a, size) or not section.is_code(pos, size):
                counts.update(names)  # Not an eligible branch destination.
        index = cls(labels, text, counts, source.cfi, 0)
        last_end = 0
        for a, end in zip(index.starts, index.starts[1:]):
            if a not in sizes:
                continue
            data, pos, size = sizes[a]
            if a in index.data and a not in text and last_end <= a and a + size == end:
                index.add_object(a, data, pos, size)
            last_end = max(last_end, a + size)
        starts = sorted(text)
        for a, end in zip(starts, starts[1:]):
            if a in index.text and a in mapped and end == a + 8:
                index.slots[a] = mapped[a]
        return index

    def slot(self, address):
        # Prove an address, NOT a function size. CFI symbol sizes can cover
        # unrelated following slots. Require a complete BTI c; B pair instead.
        if address not in self.slots or address % 4:
            return None
        data, pos = self.slots[address]
        bti, jump = struct.unpack_from("<II", data, pos)
        if bti != 0xd503245f or jump >> 26 != 0x05:
            return None
        dest = branch_target(address + 4, jump)
        if dest not in self.text or self.cfi[0] <= dest < self.cfi[1]:
            return None
        return {"slot": self.text[address], "callee": self.text[dest]}

    def locate(self, address, width):
        if self.cfi[0] <= address < self.cfi[1]:
            slot = self.slot(address) if not width else None
            return (slot, b"") if slot else None
        i = bisect_right(self.starts, address)
        if not i or self.starts[i - 1] not in self.objects:
            return None
        start = self.starts[i - 1]
        data, pos, size = self.objects[start]
        field = address - start
        if field + max(1, width) > size:
            return None
        return ({"object": self.data[start], "size": size, "field": field},
                data[pos:pos + size])

    def links(self, start, data):
        # A second, narrower form: the entire object consists of zeroes
        # and aligned, independently named addresses. No ignored bytes.
        if start % 8 or len(data) % 8:
            return None
        links = []
        for i, (value,) in enumerate(struct.iter_unpack("<Q", data)):
            if not value:
                continue
            address = value - self.bias
            if address in self.objects:
                dest = {"object": self.data[address], "size": self.objects[address][2]}
            else:
                dest = self.slot(address)
            if not dest:
                return None
            links.append({"offset": i * 8, **dest})
        return links or None


def correspondence(donor, target):
    def compare(address, offset, width):
        left = donor.locate(address, width)
        if not left:
            return None
        right = target.locate(offset, width)
        if not right or left[0] != right[0]:
            return None
        identity, data = right
        if "slot" in identity:
            return identity
        identity["sha256"] = sha(data)
        if left[1] != data:
            links = donor.links(address - identity["field"], left[1])
            if not links or links != target.links(offset - identity["field"], data):
                return None
            identity["links"] = links
        return identity
    return compare


def direct_destination(pc, word):
    # Branches into the middle of a materialization break the register proof.
    if word & 0xff000000 == 0x54000000 or word & 0x7e000000 == 0x34000000:
        imm, sign = word >> 5 & 0x7ffff, 1 << 18  # B.cond, CBZ, CBNZ
    elif word & 0x7e000000 == 0x36000000:
        imm, sign = word >> 5 & 0x3fff, 1 << 13  # TBZ, TBNZ
    else:
        return branch_target(pc, word)
    return pc + 4 * ((imm ^ sign) - sign)


def effective(pc, high, low, width):
    imm = (high >> 5 & 0x7ffff) << 2 | (high >> 29 & 3)
    page = (pc & ~4095) + (((imm ^ 0x100000) - 0x100000) << 12)
    return page + (low >> 10 & 4095) * max(1, width)


def consumer(word):
    # Xn must be overwritten, not merely used; no SP, shifts, stores,
    # sign-extension, writeback or vector forms.
    reg = word & 31
    if reg == 31 or (word >> 5 & 31) != reg:
        return None
    if word & 0xffc00000 == 0x91000000:
        return 0  # ADD Xn, Xn, #imm12
    if word & 0x3fc00000 == 0x39400000:
        return 1 << (word >> 30)  # unsigned-offset LDR[B/H/W/X] into Wn or Xn
    return None


def independent(word, reg):
    if word == 0xd503201f:  # NOP
        return True
    if word & 31 == reg:
        return False
    return (word & 0x9f000000 == 0x90000000 or  # ADRP of another register
            word & 0xffc00000 == 0x52800000 or  # MOVZ Wd
            word & 0xff800000 == 0xd2800000 or  # MOVZ Xd
            consumer(word) is not None)


def check_pairs(body, address, target, offset, changed, compare):
    """Every differing non-branch word must belong to one proved page/low pair."""
    old = [w for w, in struct.iter_unpack("<I", body)]
    new = [w for w, in struct.iter_unpack("<I", target)]
    jumps = {direct_destination(i * 4, w) for i, w in enumerate(old)}
    jumps.update(direct_destination(i * 4, w) for i, w in enumerate(new))
    refs = []
    for i, high in enumerate(old):
        reg = high & 31
        if (high & 0x9f000000 != 0x90000000 or reg == 31 or
                (high ^ new[i]) & 0x9f00001f):
            continue
        # Adjacent or separated by one demonstrably independent operation.
        j = i + 1
        if j < len(old) and independent(old[j], reg) and independent(new[j], reg):
            j += 1
        if j >= len(old) or (i not in changed and j not in changed):
            continue
        low = old[j]
        width = consumer(low)
        if (width is None or low & 31 != reg or (low ^ new[j]) & ~0x3ffc00 or
                (i + 1) * 4 in jumps or j * 4 in jumps):
            continue
        src = effective(address + 4 * i, high, low, width)
        dst = effective(offset + 4 * i, new[i], new[j], width)
        evidence = compare(src, dst, width)
        if not evidence:
            return None
        refs.append({"page": i * 4, "low": j * 4, "donor_va": hex(src),
                     "image_offset": hex(dst), **evidence})
        changed.discard(i)
        changed.discard(j)
    return refs if not changed else None
