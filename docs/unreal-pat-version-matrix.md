# Unreal PAT version matrix

This matrix tracks broad native module PAT coverage by minor engine series. A `source_snapshot` revision is a pinned official revision available for a build probe; it is not automatically a final shipping hotfix revision. `blocked` means no lawful official object/source evidence has been identified, not that the series is being silently skipped.

| Series | Evidence | Revision | Initial status |
| --- | --- | --- | --- |
| UE3/UDK | blocked | not identified | blocked |
| 4.0 | source_snapshot | 324683ce78dc07f6bcea067e13fa1200dbf90ed0 | pending_toolchain_probe |
| 4.1 | source_snapshot | db494a6e69484ea95f54fd6c848161efb6391740 | pending_toolchain_probe |
| 4.2 | source_snapshot | 5fe2e51a0cf5701dc3532a1ce9e070ac131f1ebe | pending_toolchain_probe |
| 4.3 | source_snapshot | 7af3bfb548fc87e61768e9b8114dcc21a1e476c0 | pending_toolchain_probe |
| 4.4 | source_snapshot | 888a4272e81b47352571ec50866fececbc5f1042 | pending_toolchain_probe |
| 4.5 | source_snapshot | 1ae0e639f3ef7a7e8f087015760d79c0be3ab1ec | pending_toolchain_probe |
| 4.6 | source_snapshot | fdd4cb94618ed56e482080c4ffa74e561e3b5200 | pending_toolchain_probe |
| 4.7 | source_snapshot | da002f4e457a48539713c80bf4f859786d4da7b3 | pending_toolchain_probe |
| 4.8 | source_snapshot | 2612798e97bde6d882d3e0776953cd6c83684854 | pending_toolchain_probe |
| 4.9 | source_snapshot | 216978a1dd72a6e7f7020a441672988e9e74e448 | pending_toolchain_probe |
| 4.10 | source_snapshot | 8b697724902dd66ffa2db1404e5f5fd3f6839e69 | pending_toolchain_probe |
| 4.11 | source_snapshot | c8656515de19e1198dda7158fb68e769dab9ca7e | pending_toolchain_probe |
| 4.12 | source_snapshot | 53d8f25128e362232650650f2e6121f5c49a3280 | pending_toolchain_probe |
| 4.13 | source_snapshot | 256f168eb505f80e9216142a13bdfbcf95bc8cbb | pending_toolchain_probe |
| 4.14 | source_snapshot | f2fed4a8ada804a1c4be0c8ac12ba799ef3a9552 | pending_toolchain_probe |
| 4.15 | source_snapshot | c58af60601b2c626adee503c8118741b563e821d | pending_toolchain_probe |
| 4.16 | source_snapshot | 723f393d216347f74451910b836d9a4152b01e7d | pending_toolchain_probe |
| 4.17 | source_snapshot | 96bd71478cba6500da916aef40d392a04b24302f | pending_toolchain_probe |
| 4.18 | source_snapshot | 8c89f930c37716002eacc0435f829fcaefce21e1 | pending_toolchain_probe |
| 4.19 | source_snapshot | 348a1e2390366974bc0ab6d5ef09422646a23487 | pending_toolchain_probe |
| 4.20 | source_snapshot | 72fa97d5328411cbdd63b72c97e0ca5429829ca8 | pending_toolchain_probe |
| 4.21 | source_snapshot | 22a10992c61b633deaa433dda83fe403cba8dfcd | pending_toolchain_probe |
| 4.22 | source_snapshot | a5f288fe4c49da79e5c27d82f9c7c5e3fe8f74fb | pending_toolchain_probe |
| 4.23 | source_snapshot | 103b8763251c9857db179a94a2ed77b84acc9538 | pending_toolchain_probe |
| 4.24 | source_snapshot | 587ed366e56b45c8ace409480eab1757439c2ed7 | pending_toolchain_probe |
| 4.25 | source_snapshot | dc48a4c5e4de613d8071c40ce296e5e32c52c40e | pending_toolchain_probe |
| 4.26 | source_snapshot | e42614a551ed71459e0ed0513016c8d2feef6e19 | pending_toolchain_probe |
| 4.27 | blocked | not identified | blocked |
| 5.0 | source_snapshot | 5cfab73af8596b4d81ff23859bf51b019ba94946 | pending_toolchain_probe |
| 5.1 | source_snapshot | 5d1835bde5ed7d0592e6fd7ec292241b5d76f025 | pending_toolchain_probe |
| 5.2 | source_snapshot | e72fc72d39aa1ce21b517471e3c773c6c9b46cec | pending_toolchain_probe |
| 5.3 | source_snapshot | 17cde5f3e0664605e02ba23eaa44a9adaf4c8fa8 | pending_toolchain_probe |
| 5.4 | source_snapshot | e5655910115c4ae5d3467112b9ec5247cb4aead0 | pending_toolchain_probe |
| 5.5 | source_snapshot | a1b9077dc55da607a181c09d964336f6ee50df0f | pending_toolchain_probe |
| 5.6 | source_snapshot | 59d0dcfe52c52a1d7e4e021b5a76a581483448f5 | pending_toolchain_probe |
| 5.7 | source_snapshot | e154ab4d03aeed7a436a66a0f2b6bdc6a5c65d6f | pending_toolchain_probe |
| 5.8 | source_snapshot | b126aaf8f72cd6d561fc70c5d4a05caa72b1572b | pending_toolchain_probe |
| 5.9 | source_release | 57158df66100894d30bfab1ef1050c8ca62b4707 | in_progress |

## Current blockers

- UE3/UDK: no official public native object files or authorized source snapshot are present in the evidence set. Generating native module PATs requires user-supplied licensed object/source output or another lawful Epic artifact.
- UE4.27: no official source commit for the series is currently identified in the public release history/project metadata.
- Older UE4/early UE5 snapshots may not compile with current hosted-runner toolchains; each requires an explicit toolchain probe before mass generation.
- Most pre-5.9 revisions are version-bump development snapshots, not verified final hotfix commits. They are useful representatives but must not be mislabeled as exact shipping hotfixes.
