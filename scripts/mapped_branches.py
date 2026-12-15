"""Extra evidence for private arm64 projections, never for public PATs."""

from collections import Counter, defaultdict
from pathlib import Path
import struct

from build_linux_kernel import MIN_STATED
from build_vmlinux import reason, sha
from mapped_alternatives import AlternativeTable
from mapped_references import (ReferenceIndex, branch_target, check_pairs, consumer,
                               correspondence)


def check_body(body, address, image, offset, entries, compare=None):
    """Explain all differences, including the identities of unchanged external edges."""
    size = len(body)
    if offset + size > len(image.data) or image.data.startswith(body, offset):
        return None
    target = image.data[offset:offset + size]
    changed = 0
    other = set()
    edges = []
    for pos in range(0, size, 4):
        old = struct.unpack_from("<I", body, pos)[0]
        new = struct.unpack_from("<I", target, pos)[0]
        dest = branch_target(address + pos, old)
        if dest is None:
            if old == new:
                continue
            if compare is None or (old & 0x9f000000 != 0x90000000 and consumer(old) is None):
                return None
            other.add(pos // 4)
            changed += 1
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
        edges.append({"offset": pos, **entries[dest][1],
                      "donor_va": hex(dest), "image_offset": hex(landing)})
    if not changed or size - 4 * changed < MIN_STATED:
        return None
    proof = {"donor_va": hex(address), "donor_body_sha256": sha(body),
             "changed_words": changed, "edges": edges}
    if other:
        refs = check_pairs(body, address, target, offset, other, compare)
        if not refs:
            return None
        proof["references"] = refs
        # Allow paired replay to reconstruct the complete donor body, including
        # changed branches in a mixed proof, not just trust a word count.
        proof["changes"] = [[i, struct.unpack_from("<I", body, i)[0]]
                            for i in range(0, size, 4) if body[i:i+4] != target[i:i+4]]
    return proof


def branch_counts(sites, seen, scope, *, references=False):
    linked = {a for a in scope if a in sites and "branch_proof" in sites[a]
              and (not references or "references" in sites[a]["branch_proof"])}
    return {"sites": len(linked), "matched_addresses": len(linked & seen.keys()),
            "automatic": sum(bool(seen.get(a)) for a in linked)}


def linkage_counts(sites, scope):
    total = {"sites": 0, "export_loads": 0, "marked_slots": 0}
    for a in scope:
        proof = sites.get(a, {}).get("branch_proof", {})
        refs = proof.get("references", ())
        loads = sum("export" in ref for ref in refs)
        slots = sum("donor_marker" in ref for ref in refs)
        total["sites"] += bool(loads or slots)
        total["export_loads"] += loads
        total["marked_slots"] += slots
    return total


def branch_arguments(parser):
    parser.add_argument("--verify-branches", action="store_true",
                        help="verify exact arm64 B/BL destinations in private mapped profiles")
    parser.add_argument("--verify-callee-aliases", action="store_true",
                        help="also verify whole-body callee alias groups (requires --verify-branches)")
    parser.add_argument("--reference-map", type=Path, metavar="DATA_VAS",
                        help="verify named ADRP pairs using linked data VAs (requires --verify-branches)")
    parser.add_argument("--export-versions", type=Path, metavar="MODULE_SYMVERS",
                        help="check repeated exported data loads (requires --reference-map)")
    parser.add_argument("--verify-cfi-markers", action="store_true",
                        help="check hidden donor type markers on named slots (requires --reference-map)")
    parser.add_argument("--alternatives", nargs=2, type=lambda s: int(s, 16),
                        metavar=("START", "END"),
                        help="hex Image offsets of the alternatives table (requires --verify-branches)")


def evidence_settings(verify_callee_aliases, alternatives):
    settings = {}
    if verify_callee_aliases:
        settings["verify_callee_aliases"] = True
    if alternatives is not None:
        settings["alternatives"] = list(alternatives)
    return settings


class BranchEvidence:
    def __init__(self, image, offsets, next_start, verify_callee_aliases, alternatives,
                 references=None):
        self.references = references
        self.image = image
        self.labels = {name: addrs[0] for name, addrs in offsets.items()
                       if len(addrs) == 1 and len(image.names[addrs[0]]) == 1 and not addrs[0] % 4}
        self.next_start = next_start
        self.alias_offsets = offsets if verify_callee_aliases else None
        self.table = (AlternativeTable.from_image(image.data, alternatives)
                      if alternatives is not None else None)
        self.proofs = defaultdict(dict)

    def alias_targets(self, source, counts):
        # Only destinations, never callers. A zero-size symbol can explain an
        # extra map label at this start but cannot contribute a function name.
        extents = Counter()
        markers = defaultdict(set)
        for (idx, pos, size), names in source.functions.items():
            address = source.sections[idx].address + pos
            if size:
                extents[address] += 1
            else:
                markers[address].update(names)

        targets = {}
        for (idx, pos, size), names in source.functions.items():
            if len(names) < 2 or not size:
                continue
            section = source.sections[idx]
            address = section.address + pos
            if (extents[address] != 1 or reason(source, address, size) or
                    not section.is_code(pos, size)):
                continue
            group = sorted(names)
            offsets = self.alias_offsets.get(group[0], ())
            if len(offsets) != 1:
                continue
            offset = offsets[0]
            labels = self.image.names[offset]
            if (offset % 4 or offset + size > self.next_start[offset] or
                    not names <= labels <= names | markers.get(address, set()) or
                    any(counts[n] != 1 or len(self.alias_offsets[n]) != 1 for n in labels)):
                continue
            body = section.data[pos:pos + size]
            if self.image.data.startswith(body, offset):
                targets[address] = offset, {"callee": group[0], "callee_aliases": group[1:],
                                            "callee_size": size, "callee_sha256": sha(body)}
        return targets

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
            entries[address] = self.labels[name], {"callee": name}

        aliases = self.alias_targets(source, counts) if self.alias_offsets is not None else {}
        entries.update(aliases)
        donor_table = None
        compare = None
        if self.references is not None and source.objects is not None:
            donor = ReferenceIndex.from_source(
                source, versions=self.references.versions,
                verify_cfi_markers=self.references.verify_cfi_markers)
            compare = correspondence(donor, self.references)

        identity = source.metadata["vmlinux_sha256"]
        for idx, pos, size in source.functions:
            section = source.sections[idx]
            address = section.address + pos
            if address not in entries or address in aliases or size < MIN_STATED + 4:
                continue
            offset, entry = entries[address]
            body = section.data[pos:pos + size]
            proof = check_body(body, address, self.image, offset, entries, compare)
            if not proof:
                continue
            sizes = self.proofs[offset]
            # Retain every competing size even when it fails the end check.
            current = sizes.setdefault(size, None)
            # Prefer the existing branch-only witness regardless of donor order.
            linkage = any("export" in r or "donor_marker" in r for r in proof.get("references", ()))
            rank = linkage, "references" in proof, identity
            if current and current[0] <= rank:
                continue
            end = self.next_start[offset]
            if offset + size != end:
                if (not self.table or not source.alternatives or offset + size > end or
                        not section.is_code(pos, end - offset)):
                    continue
                tail = self.table.witness(self.image.data, offset, size, end)
                if not tail or not section.data.startswith(self.image.data[offset + size:end], pos + size):
                    continue
                if donor_table is None:
                    donor_table = AlternativeTable(*source.alternatives)
                if donor_table.layout(address, size, address + end - offset) != tail["records"]:
                    continue
                if any(body[j:j+n] != self.image.data[offset+j:offset+j+n]
                       for j, _, _, n in tail["records"]):
                    continue
                proof["alternatives"] = tail
            sizes[size] = rank, entry["callee"], proof

    def supplement(self, starts, exact, claims, bounds):
        """Never rescue a rejected literal or override an exact size or alias."""
        extra = {}
        for offset in starts[:-1]:
            sizes = self.proofs.get(offset)
            if offset in exact or not sizes or len(sizes) != 1:
                continue
            size, evidence = next(iter(sizes.items()))
            if not evidence:
                continue
            (_, _, identity), name, proof = evidence
            # A proved replacement tail is storage, not part of the PAT.
            body = self.image.data[offset:offset + size]
            # Register only the first copy. A second copy, even unaligned,
            # will then veto the new claim in the ordinary whole-Image scan.
            if body in claims:
                continue
            claims[body] = {name}
            bounds[offset, size] = {name: identity}
            extra[offset] = proof
        return extra
