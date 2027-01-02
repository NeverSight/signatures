#!/usr/bin/env python3
"""Split a large PAT into NeverD's balanced part-file convention."""
from __future__ import annotations

import argparse
import math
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
    count = math.ceil(len(data) / limit)
    while True:
        target = math.ceil(len(data) / count)
        parts = []
        current = bytearray()
        for line in lines:
            if current and len(current) + len(line) > target:
                parts.append(bytes(current))
                current = bytearray()
            current += line
        if current:
            parts.append(bytes(current))
        if len(parts) <= count and all(len(part) <= limit for part in parts):
            break
        if len(parts) == count:
            raise ValueError(f"cannot split {path} into parts below {limit} bytes")
        count = len(parts)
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
