#!/usr/bin/env python3
"""Split a large PAT into NeverD's balanced part-file convention."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

DEFAULT_LIMIT = 50 * 1024 * 1024


def part_path(path, index):
    if index == 1:
        return path
    if path.suffix != ".pat":
        raise ValueError(f"not a .pat file: {path}")
    return path.with_name(f"{path.stem}.part{index}.pat")


def split_lines(path, limit=DEFAULT_LIMIT):
    path = path.resolve()
    data = path.read_bytes()
    if len(data) <= limit:
        return [path]
    lines = data.splitlines(keepends=True)
    if any(len(line) > limit for line in lines):
        raise ValueError(f"{path} contains a single PAT line larger than {limit} bytes")
    parts = []
    current = []
    current_size = 0
    for line in lines:
        if current and current_size + len(line) > limit:
            parts.append(b"".join(current))
            current = []
            current_size = 0
        current.append(line)
        current_size += len(line)
    if current:
        parts.append(b"".join(current))
    paths = [part_path(path, index) for index in range(1, len(parts) + 1)]
    for part, part_data in zip(paths, parts):
        part.write_bytes(part_data)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pat", type=Path)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    args = parser.parse_args()
    paths = split_lines(args.pat, args.limit)
    for path in paths:
        print(path)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
