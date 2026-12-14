"""Extra evidence for private arm64 projections, never for public PATs."""

from collections import Counter, defaultdict
import struct

from build_linux_kernel import MIN_STATED
from build_vmlinux import reason, sha


def branch_target(pc, word):
    # A64 B and BL carry a signed displacement in instruction words.
    if word & 0x7c000000 != 0x14000000:
        return None
    value = word & 0x03ffffff
    return pc + 4 * ((value ^ 0x02000000) - 0x02000000)


def check_body(body, address, image, offset, entries):
    """Explain all differences, including the identities of unchanged external edges."""
    size = len(body)
    if offset + size > len(image.data) or image.data.startswith(body, offset):
        return None
    target = image.data[offset:offset + size]
    changed = 0
    edges = []
    for pos in range(0, size, 4):
        old = struct.unpack_from("<I", body, pos)[0]
        new = struct.unpack_from("<I", target, pos)[0]
        dest = branch_target(address + pos, old)
        if dest is None:
            if old != new:
                return None
            continue
        if old >> 26 != new >> 26:
            return None
        landing = branch_target(offset + pos, new)
        if address <= dest < address + size:
            if old != new:
                return None
            continue
        if dest not in entries or entries[dest][0] != landing or offset <= landing < offset + size:
            return None
        changed += old != new
        edges.append({"offset": pos, "callee": entries[dest][1],
                      "donor_va": hex(dest), "image_offset": hex(landing)})
    if not changed or size - 4 * changed < MIN_STATED:
        return None
    return {"donor_va": hex(address), "donor_body_sha256": sha(body),
            "changed_words": changed, "edges": edges}


def branch_counts(sites, seen, scope):
    linked = {a for a in scope if a in sites and "branch_proof" in sites[a]}
    return {"sites": len(linked), "matched_addresses": len(linked & seen.keys()),
            "automatic": sum(bool(seen.get(a)) for a in linked)}


class BranchEvidence:
    def __init__(self, image, offsets):
        self.image = image
        self.labels = {name: addrs[0] for name, addrs in offsets.items()
                       if len(addrs) == 1 and len(image.names[addrs[0]]) == 1 and not addrs[0] % 4}
        self.proofs = defaultdict(dict)

    def observe(self, source):
        # These two indexes exclude ambiguous spellings and competing ELF
        # extents even when only one of the alternatives would be eligible.
        counts = Counter(name for names in source.functions.values() for name in names)
        starts = Counter(source.sections[i].address + pos for i, pos, _ in source.functions)
        entries = {}
        for (idx, pos, size), names in source.functions.items():
            if len(names) != 1:
                continue
            name = next(iter(names))
            section = source.sections[idx]
            address = section.address + pos
            if (name not in self.labels or counts[name] != 1 or starts[address] != 1 or
                    reason(source, address, size) or
                    not section.is_code(pos, size)):
                continue
            entries[address] = self.labels[name], name

        identity = source.metadata["vmlinux_sha256"]
        for idx, pos, size in source.functions:
            section = source.sections[idx]
            address = section.address + pos
            if address not in entries or size < MIN_STATED + 4:
                continue
            offset, name = entries[address]
            body = section.data[pos:pos + size]
            proof = check_body(body, address, self.image, offset, entries)
            if proof:
                sizes = self.proofs[offset]
                if size not in sizes or identity < sizes[size][0]:
                    sizes[size] = identity, name, proof

    def supplement(self, starts, exact, claims, bounds):
        """Never rescue a rejected literal or override an exact size or alias."""
        extra = {}
        for offset, end in zip(starts, starts[1:]):
            sizes = self.proofs.get(offset)
            if offset in exact or not sizes or len(sizes) != 1:
                continue
            size, (identity, name, proof) = next(iter(sizes.items()))
            # The donor supplies the size. Require a real next label at that
            # distance as a second check; never trim or pad to reach one.
            if offset + size != end:
                continue
            body = self.image.data[offset:end]
            # Register only the first copy. A second copy, even unaligned,
            # will then veto the new claim in the ordinary whole-Image scan.
            if body in claims:
                continue
            claims[body] = {name}
            bounds[offset, size] = {name: identity}
            extra[offset] = proof
        return extra
