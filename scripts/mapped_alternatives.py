"""Check linked arm64 replacement storage; never treat it as function bytes."""

from bisect import bisect_left
import struct

from build_vmlinux import sha


class AlternativeTable:
    # struct alt_instr: both displacements are relative to their own fields.
    record = struct.Struct("<iiHBB")

    def __init__(self, address, data, image_size=None):
        if address < 0 or address % 4 or not data or len(data) % self.record.size:
            raise ValueError("invalid .altinstructions extent")
        limit = address + len(data)
        originals, replacements = [], []
        for i, (a, b, feature, size, length) in enumerate(self.record.iter_unpack(data)):
            pc = address + i * self.record.size
            original, replacement = pc + a, pc + 4 + b
            if image_size is not None:
                for start, count in ((original, size), (replacement, length)):
                    if (start % 4 or count % 4 or not 0 <= start < image_size or
                            start + count > image_size or start < limit and start + count > address):
                        raise ValueError(f"invalid Image alternative at {pc:#x}")
                if not size or length not in (0, size):
                    raise ValueError(f"invalid Image alternative length at {pc:#x}")
            originals.append((original, replacement, feature, size, length))
            if length:
                replacements.append((replacement, original, feature, length, size))
        self.originals = sorted(originals)
        self.replacements = sorted(replacements)

    @classmethod
    def from_image(cls, data, bounds):
        start, end = bounds
        if not 0 <= start < end <= len(data):
            raise ValueError("alternative table outside Image")
        return cls(start, data[start:end], len(data))

    @staticmethod
    def intersecting(rows, start, end):
        # Size is a u8. Include preceding intervals crossing the lower bound.
        first = bisect_left(rows, (start - 255,))
        last = bisect_left(rows, (end,), lo=first)
        return [r for r in rows[first:last] if r[0] + r[3] > start]

    def layout(self, start, size, end):
        """All originals inside the body; all replacements tile precisely the tail."""
        if end <= start + size:
            return None
        cursor = start
        records = []
        for orig, repl, feature, n, length in self.intersecting(self.originals, start, end):
            if (not n or length != n or feature & 0x8000 or orig < cursor or
                    orig + n > start + size or orig % 4 or n % 4):
                return None
            records.append([orig - start, repl - start, feature, n])
            cursor = orig + n
        cursor = start + size
        stored = self.intersecting(self.replacements, start, end)
        if len(records) != len(stored):
            return None
        for repl, orig, feature, length, n in stored:
            if repl != cursor or not start <= orig < start + size:
                return None
            cursor += length
        return records if cursor == end else None

    def witness(self, data, start, size, end):
        records = self.layout(start, size, end)
        if not records:
            return None
        return {"end": hex(end), "records": records, "sha256": sha(data[start + size:end])}
