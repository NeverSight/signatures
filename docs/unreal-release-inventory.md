# Unreal Engine release inventory: compatibility QA

This companion to [`unreal-release-inventory.json`](unreal-release-inventory.json) tracks public engine releases for NeverSight/NeverD#1026 and #1027. It is documentation, **not a binary signature pack** and is not consumed as runtime detection data.

## Initial coverage

| Track | Public release-series records | Product verification |
| --- | ---: | --- |
| UE3 / UDK historical family | 1 | Not run |
| UE4 (4.0–4.27) | 28 | Not run |
| UE5 (5.0–5.9) | 10 | Not run |
| Total | 39 | 0 verified |

Each record cites an official publication. Individual patch releases and historical UDK builds are not yet exhaustively cataloged. The latest stable series confirmed in this review is [5.9](https://www.unrealengine.com/news/unreal-engine-5-9-is-now-available), announced 2026-12-10. The [UE6 roadmap](https://www.unrealengine.com/news/state-of-unreal-2026-top-news-from-the-show) is not a stable release. The UDK is a historical edition without UE3 C++ source access; use the [official licensing resources](https://www.unrealengine.com/previous-versions/udk-licensing-resources) to distinguish access from permitted redistribution.

## QA records

Keep a separate, explicitly authorized fixture record for each tested release. Report the engine series and exact patch version, platform and architecture, source of the version declaration, fixture ownership/authorization, expected version, actual result, and test command or receipt. Distinguish a documented release from an available fixture, a fixture from an executed test, and execution from a passing result. Do not assume that every release supports every candidate platform. Use ordinary self-authored test projects and non-Unreal negative controls. A missing, ambiguous or inconsistent declaration must be reported as unknown, not attributed to the most recent release.

The inventory is confined to public release metadata and QA planning. It does not include proprietary source, third-party game binaries, internal addresses, byte patterns or live-process access. No native engine or NeverD build, product regression or performance comparison has been performed for this inventory. Update the inventory when official release documentation adds a version; retain provenance and record verification independently.
