#!/usr/bin/env python3
"""Build a local-only literal PAT for one arm64 Image with an independent text map."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import tempfile

from build_linux_kernel import linked_pattern
from build_vmlinux import (collect_names, conflicting_patterns, digest, load,
                           load_check, reason, sha)
from check_vmlinux_matches import candidate_aliases
from mapped_references import check_reference_inputs, reference_inputs
from mapped_branches import (BranchEvidence, branch_arguments, branch_counts,
                             evidence_settings, linkage_counts)


def project(image, sources, *, verify_branches=False, verify_callee_aliases=False,
            alternatives=None, references=None):
    """A map can confirm a spelling, never a body or a length."""
    starts = sorted(image.names)
    next_start = dict(zip(starts, starts[1:] + [len(image.data)]))
    offsets = defaultdict(list)
    for address, names in image.names.items():
        for name in names:
            offsets[name].append(address)

    # A cast to a shorter extent is not evidence. Keep competing sizes until
    # every donor has been seen, even if the longer body crosses a label.
    support = defaultdict(dict)
    if not verify_branches and (verify_callee_aliases or alternatives is not None or
                                references is not None):
        raise ValueError("extra evidence requires --verify-branches")
    branches = (BranchEvidence(image, offsets, next_start, verify_callee_aliases,
                               alternatives, references)
                if verify_branches else None)
    for source in sources:
        if source.target != "arm/64":
            raise ValueError("expected an arm64 donor ELF")
        identity = source.metadata["vmlinux_sha256"]
        for (idx, start, size), names in source.functions.items():
            section = source.sections[idx]
            if reason(source, section.address + start, size) is not None:
                continue
            for name in names:
                if name not in offsets:
                    continue
                body = section.data[start:start + size]
                for address in offsets[name]:
                    if address % 4 or not image.data.startswith(body, address):
                        continue
                    proofs = support[address].setdefault(size, {})
                    proofs[name] = min(identity, proofs.get(name, identity))

        if branches is not None:
            branches.observe(source)

    claims, bounds = {}, {}
    for address, sizes in support.items():
        if len(sizes) != 1:
            continue
        size, proofs = next(iter(sizes.items()))
        if address + size > next_start[address]:
            continue
        body = image.data[address:address + size]
        collect_names(claims, body, proofs)
        bounds[address, size] = proofs

    extra = {}
    if branches is not None:
        extra = branches.supplement(starts, support, claims, bounds)

    # NeverD matches bytes, not (address, bytes) pairs. One occurrence at
    # an unproven position invalidates the entire pattern on this Image.
    rejected, _ = conflicting_patterns(claims, [(image.data, bounds)])
    allowed = {body: names for body, names in claims.items() if names and body not in rejected}
    rows = sorted(linked_pattern(body, names) for body, names in allowed.items())
    sites = {}
    for (address, size), proofs in bounds.items():
        body = image.data[address:address + size]
        if body in allowed:
            sites[address] = {"donor_size": size, "body_sha256": sha(body),
                              "sources": {name: proofs[name] for name in sorted(allowed[body])}}
            if address in extra:
                sites[address]["branch_proof"] = extra[address]
    return rows, sites


def verify_matches(matches, sites):
    """Require the actual CLI to return only the claims audited above."""
    seen = {}
    for row in matches:
        address = int(row["addr"], 16)
        site = sites.get(address)
        names = {row["name"], *candidate_aliases(row)}
        if (not site or row["func_len"] != site["donor_size"] or
                names != set(site["sources"])):
            raise ValueError(f"unverified replay at {address:#x}")
        auto = row["auto_name"]
        if auto and (auto not in names or row.get("name_evidence") != "image_symbol"):
            raise ValueError(f"unverified automatic name at {address:#x}")
        if seen.setdefault(address, auto) != auto:
            raise ValueError(f"inconsistent automatic names at {address:#x}")
    if not seen:
        raise ValueError("no replay matches")
    return seen


def build(image, offsets, donors, neverd, output, *, verify_branches=False,
          verify_callee_aliases=False, alternatives=None, reference_map=None,
          export_versions=None, verify_cfi_markers=False):
    if output.exists():
        raise FileExistsError(f"expected a new private output directory: {output}")
    check = load_check(image, offsets)
    identities = set()
    options = {"arm64_code": verify_branches}
    references, ref_settings = reference_inputs(check, reference_map, export_versions,
                                                verify_cfi_markers)
    if references is not None:
        options["arm64_objects"] = True

    def inputs():
        for path in donors:
            source = load("donor", path, None, **options)
            identity = source.metadata["vmlinux_sha256"]
            if identity in identities:
                raise ValueError(f"duplicate donor: {path}")
            identities.add(identity)
            yield source

    settings = evidence_settings(verify_callee_aliases, alternatives)
    rows, sites = project(check, inputs(), verify_branches=verify_branches,
                          references=references, **settings)
    if not rows:
        raise ValueError("no corroborated whole-body patterns")
    data = ("\n".join(rows) + "\n---\n").encode()
    name = f"kernel-{check.metadata['image_sha256']}.pat"
    with tempfile.TemporaryDirectory() as scratch:
        pat = Path(scratch) / name
        pat.write_bytes(data)
        matches = json.loads(subprocess.check_output(
            [neverd, "sigs", image.resolve(), "--sig-file", pat, "--json"]))
        seen = verify_matches(matches, sites)
    if (digest(image) != check.metadata["image_sha256"] or
            digest(offsets) != check.metadata["map_sha256"]):
        raise ValueError("Image or text map changed during verification")

    receipt = {"target_only": True, "image_sha256": check.metadata["image_sha256"],
               "map_sha256": check.metadata["map_sha256"], "text_addresses": len(check.names),
               "donors": sorted(identities), "file": name, "pattern_sha256": sha(data),
               "patterns": len(rows), "corroborated_sites": len(sites),
               "matched_addresses": len(seen), "automatic": sum(bool(v) for v in seen.values())}
    if verify_branches:
        receipt["branch_check"] = branch_counts(sites, seen, sites)
        receipt.update(settings)
    if references is not None:
        check_reference_inputs(reference_map, export_versions, ref_settings)
        receipt.update(ref_settings)
        if export_versions is not None or verify_cfi_markers:
            receipt["linkage_check"] = linkage_counts(sites, sites)
        receipt["reference_check"] = branch_counts(sites, seen, sites, references=True)
    output.mkdir(parents=True)
    (output / name).write_bytes(data)
    with (output / "sites.jsonl").open("w", encoding="utf-8") as stream:
        for address in sorted(sites):
            entry = {"offset": hex(address), **sites[address], "matched": address in seen,
                     "auto_name": seen.get(address, "")}
            print(json.dumps(entry, sort_keys=True), file=stream)
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("offsets", type=Path, help="text offsets in --check-map format")
    parser.add_argument("--source", type=Path, action="append", required=True, metavar="VMLINUX")
    parser.add_argument("--run", required=True, type=Path, metavar="NEVERD")
    parser.add_argument("--output", type=Path, required=True,
                        help="new private directory outside the runtime tree")
    branch_arguments(parser)
    args = parser.parse_args()
    print(json.dumps(build(args.image, args.offsets, args.source, args.run, args.output,
                           verify_branches=args.verify_branches,
                           verify_callee_aliases=args.verify_callee_aliases,
                           alternatives=args.alternatives, reference_map=args.reference_map,
                           export_versions=args.export_versions,
                           verify_cfi_markers=args.verify_cfi_markers),
                     indent=2))
