# Community signature source intake audit

## FLIRTDB

Reviewed upstream `Maktm/FLIRTDB` master at `c0889810e6ec8aea58d9793fbfd3518f6126b8c9` against `NeverSight/signatures` main at `3d5c209fe120c075de574bccb2d1202bd8815fc1` on 2027-01-01 UTC. This is a repository metadata and licensing review, not a signature import or matching experiment.

The upstream repository tree reports 221 PAT files, 192 SIG files, 148 EXC files, six LIB files, three LBW files, one ERR file and one README. No LICENSE, COPYING or NOTICE file was found in the tree; the GitHub license field is null. The README also cautions against redistributing original library files. Public availability is not an explicit license to redistribute signatures or derived material. **Disposition: no upstream files imported.**

### Category-level overlap

| Category | Existing inventory observation | Disposition |
| --- | --- | --- |
| Boost | Existing related pattern and provenance filenames | Exact version, license and platform equivalence unverified |
| OpenSSL | Existing related pattern and provenance filenames | Exact version, license and platform equivalence unverified |
| Microsoft runtime/toolchain | Existing MSVC-related profiles and metadata | Exact component coverage unverified |
| Other upstream library categories | No equivalent confirmed from the path inventory | Coverage unknown; require independent provenance and license review |

A path or filename does not establish exact coverage, signature equivalence, source identity, or consumer compatibility. The inventory is deliberately category-level; it does not identify missing function-location patterns or individual upstream file paths.

### Intake policy

Before accepting any third-party material, confirm its explicit redistribution permission, original source/version, provenance, platform/configuration and compatible consumer format. Prefer independently authorized ordinary library build artifacts for compatibility QA. Keep unverified records separate from supported coverage, and document any validation results. Do not copy executable libraries, third-party binary-location patterns, or data lacking provenance or redistribution permission. No upstream code, signature contents, or binaries were downloaded or executed during this review.
