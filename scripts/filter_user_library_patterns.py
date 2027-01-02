#!/usr/bin/env python3
"""Drop user-library .pat lines whose bytes commonly occur in unrelated code.

A third-party library archive also carries code that every program
instantiates, and short accessors that unrelated routines compile to the same
bytes. This filter removes whole classes of such lines:

- compiler-generated exception funclets, hashed names and lambda bodies;
- functions owned by namespace `std`, and C runtime or Windows SDK functions
  that the headers inline into every object;
- lines that state fewer than `--min-stated` bytes exactly;
- with `--evidence`, routines whose bytes another routine shares exactly in
  some source version, and short routines that differ from another routine
  of the same length in only a few bytes, such as a moved field offset.

With `--withdraw-conflicts`, the input is an already published pack and
`--evidence` holds newly added sources. Only published lines whose exact
bytes another routine claims there are removed.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

FUNCLET = re.compile(r"^(?:__ehhandler\$|__unwindfunclet\$|__catch(?:sym|block)?\$|"
                     r"\?(?:dtor|catch|fin|filt)\$)")
OPAQUE = re.compile(r"^\?\?@[0-9a-f]{32}@$|^\$|^\?(?:\?[0-9A-Z])?<lambda_|^\?\?__[EF]\$S\d+@")
MATH = ("abs|fabs|acos|asin|atan|atan2|acosh|asinh|atanh|cbrt|ceil|copysign|cos|cosh|erf|erfc|"
        "exp|exp2|expm1|fdim|floor|fma|fmax|fmin|fmod|fpclassify|frexp|hypot|ilogb|isfinite|"
        "isgreater|isgreaterequal|isinf|isless|islessequal|islessgreater|isnan|isnormal|"
        "isunordered|ldexp|lgamma|llrint|llround|log|log10|log1p|log2|logb|lrint|lround|modf|"
        "nearbyint|nextafter|nexttoward|pow|remainder|remquo|rint|round|scalbln|scalbn|signbit|"
        "sin|sinh|sqrt|tan|tanh|tgamma|trunc")
CRT = re.compile(
    r"^_*(?:(?:local_stdio_\w+_options|InlineInterlocked\w+|Wspiapi\w+|Atomic_\w+)|"
    r"(?:v?c?(?:f|s|sn|sc)?w?(?:printf|scanf)(?:_[sp])?(?:_l)?)|"
    r"(?:w?mem(?:cmp|chr|cpy|move|set))|(?:str|wcs)(?:len|cmp|chr|cpy|cat)|"
    rf"(?:{MATH})[fl]?)$")
# Global overloads and classes that the C++ runtime headers inline.
GLOBAL_RUNTIME = re.compile(rf"^(?:(?:{MATH}|div|ldiv|lldiv|imaxabs|imaxdiv|_?w?(?:s?open|execl\w*|spawnl\w*))"
                            r"|type_info::.*)$")
ANON = re.compile(r"\?A0x[0-9a-fA-F]+")
STD_OWNER = re.compile(r"^(?:std|stdext)::")
DYNAMIC = re.compile(r"^void __cdecl `dynamic (?:initializer|atexit destructor) for ['`]")
HELPER = re.compile(r"^\?\?_[FHINOP]@")  # closure and vector iterator helpers
CALLCONV = re.compile(r"__(?:cdecl|stdcall|thiscall|fastcall|vectorcall)\s+")
NEAR_LIMIT = 256
NEAR_BYTES = 4


def split(text: str):
    tokens = text.split()
    lead, crc_len, crc, total = tokens[0], int(tokens[1], 16), tokens[2], int(tokens[3], 16)
    index = 5 if tokens[4].startswith("!") else 4
    names = []
    while index + 1 < len(tokens) and tokens[index][0] in ":^&%":
        if tokens[index][0] == ":":
            names.append(tokens[index + 1])
        index += 2
    tail = tokens[index] if index < len(tokens) else ""
    return lead, crc_len, crc, total, tail, names


def fixed(pattern: str) -> int:
    return sum(1 for i in range(0, len(pattern), 2) if pattern[i] != ".")


def stated_bytes(lead: str, crc_len: int, total: int, tail: str) -> int:
    room = max(0, total - len(lead) // 2)
    crc = min(crc_len, room)
    return fixed(lead[:2 * total]) + crc + fixed(tail[:2 * (room - crc)])


def flatten(demangled: str) -> str:
    """Remove template arguments and quoted scopes, keeping lambda owners."""
    flat, depth, quoted = [], 0, 0
    i = 0
    while i < len(demangled):
        ch = demangled[i]
        if ch == "`":
            quoted += 1
        elif ch == "'" and quoted:
            quoted -= 1
        elif quoted:
            pass
        elif not depth and demangled.startswith("operator", i) and \
                (i == 0 or not (demangled[i - 1].isalnum() or demangled[i - 1] == "_")):
            flat.append("operator")
            i += len("operator")
            if demangled.startswith("()", i):
                i += 2
            while i < len(demangled) and demangled[i] in "<>=!+-*/%^&|~[],":
                i += 1
            continue
        elif ch == "<":
            if not depth and demangled.startswith("<lambda_", i):
                flat.append("lambda_")
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif not depth:
            flat.append(ch)
        i += 1
    return "".join(flat)


def qualified_name(demangled: str) -> str:
    """The function's own qualified name, without templates or signature."""
    dynamic = DYNAMIC.match(demangled)
    if dynamic:
        inner = demangled[dynamic.end():].removesuffix("''(void)")
        text = flatten(inner)
        if CALLCONV.search(text):
            return qualified_name(inner)
        # A plain variable: `<type> <qualified name>`.
        return text.strip().rsplit(" ", 1)[-1]
    text = flatten(demangled)
    match = CALLCONV.search(text)
    if match:
        text = text[match.end():]
        # A returned function pointer wraps the name: `(__cdecl * __cdecl f(...))`.
        while text[:1] in ("*", "&", "("):
            text = text.lstrip("*&( ")
            text = re.sub(r"^(?:__ptr64|__restrict|const|volatile)\s+", "", text)
            match = CALLCONV.match(text)
            if match:
                text = text[match.end():]
    return text.split("(")[0].lstrip("*& ").strip()


def demangle(tool: str, names: list[str]) -> dict[str, str]:
    if not names:
        return {}
    result = subprocess.run([tool], input="\n".join(names) + "\n", capture_output=True,
                            text=True, errors="replace")
    table = {}
    for block in result.stdout.split("\n\n"):
        rows = block.strip().splitlines()
        if len(rows) == 2:
            table[rows[0]] = rows[1]
    return table


def is_std(name: str, table: dict[str, str]) -> bool:
    return name in table and bool(STD_OWNER.match(qualified_name(table[name])))


def is_lambda(name: str, table: dict[str, str]) -> bool:
    return name in table and qualified_name(table[name]).startswith("lambda_")


def is_runtime(name: str, table: dict[str, str]) -> bool:
    if HELPER.match(name):
        return True
    if name in table:
        return bool(GLOBAL_RUNTIME.match(qualified_name(table[name])))
    return bool(CRT.match(name))


def identity(name: str) -> str:
    return ANON.sub("?A0x", name)


def body_key(parts) -> tuple:
    lead, crc_len, crc, total, tail, _ = parts
    return lead, crc_len, crc, total, tail


def differences(a: str, b: str, limit: int) -> int:
    count = 0
    for i in range(0, len(a), 2):
        x, y = a[i:i + 2], b[i:i + 2]
        if x != y and x != ".." and y != "..":
            count += 1
            if count > limit:
                break
    return count


def rivals(evidence: list[str]) -> tuple[set[str], set[tuple]]:
    """Names sharing bytes with another routine, and near-identical bodies."""
    # Names stated together on one line are aliases of one routine.
    bodies: dict[tuple, set[str]] = defaultdict(set)
    claims: dict[tuple, set[frozenset[str]]] = defaultdict(set)
    for text in evidence:
        parts = split(text)
        key, names = body_key(parts), frozenset(identity(n) for n in parts[5])
        bodies[key] |= names
        claims[key].add(names)
    shared: set[str] = set()
    groups: dict[tuple, list[tuple]] = defaultdict(list)
    for key, names in bodies.items():
        if not frozenset.intersection(*claims[key]):
            shared |= names
        if key[3] <= NEAR_LIMIT:
            groups[(key[3], key[0][:16])].append(key)
    near: set[tuple] = set()
    for group in groups.values():
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if bodies[a] & bodies[b]:
                    continue
                count = differences(a[0], b[0], NEAR_BYTES)
                if count > NEAR_BYTES:
                    continue
                if a[1:3] == b[1:3]:
                    count += differences(a[4], b[4], NEAR_BYTES)
                elif a[1] > 16 or b[1] > 16:
                    continue
                else:
                    count += 1  # a short checksum span hides the exact count
                if count <= NEAR_BYTES:
                    near.update((a, b))
    return shared, near


def withdraw_conflicts(lines: list[str], evidence: list[str]) -> list[str]:
    claims: dict[tuple, list[frozenset[str]]] = defaultdict(list)
    for text in evidence:
        parts = split(text)
        claims[body_key(parts)].append(frozenset(identity(n) for n in parts[5]))
    kept = []
    for text in lines:
        parts = split(text)
        names = {identity(n) for n in parts[5]}
        if all(names & claim for claim in claims.get(body_key(parts), ())):
            kept.append(text)
    return kept


def reason(text: str, table: dict[str, str], min_stated: int,
           shared=frozenset(), near=frozenset()) -> str | None:
    parts = split(text)
    lead, crc_len, _, total, tail, names = parts
    if any(FUNCLET.match(n) for n in names):
        return "exception_funclet"
    if any(OPAQUE.match(n) or is_lambda(n, table) for n in names):
        return "opaque_name"
    if any(is_runtime(n, table) for n in names):
        return "c_runtime"
    if any(is_std(n, table) for n in names):
        return "standard_library"
    if stated_bytes(lead, crc_len, total, tail) < min_stated:
        return "few_stated_bytes"
    if any(identity(n) in shared for n in names):
        return "shared_in_other_version"
    if body_key(parts) in near:
        return "near_identical_sibling"
    return None


def read(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text().splitlines()
            if line.strip() and line.strip() != "---" and not line.startswith((";", "#"))]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--min-stated", type=int, default=48)
    parser.add_argument("--evidence", type=Path, action="append", default=[],
                        help="unfolded .pat output of the same sources")
    parser.add_argument("--undname", default="llvm-undname")
    parser.add_argument("--withdraw-conflicts", action="store_true",
                        help="only remove published lines that --evidence contradicts")
    args = parser.parse_args(argv)
    if args.withdraw_conflicts and not args.evidence:
        parser.error("--withdraw-conflicts needs --evidence")
    lines = read(args.input)
    for line in lines:
        tokens = line.split()
        if len(tokens) < 6 or not tokens[4].startswith(":"):
            print(f"{args.input}: not an ordinary pattern line: {line[:120]}", file=sys.stderr)
            return 1
    if args.withdraw_conflicts:
        kept = withdraw_conflicts(lines, [line for path in args.evidence for line in read(path)])
        if not kept:
            print(f"{args.input}: no lines left", file=sys.stderr)
            return 1
        args.output.write_bytes(("\n".join(kept) + "\n---\n").encode())
        print(json.dumps({"kept": len(kept), "withdrawn": len(lines) - len(kept)}))
        return 0
    mangled = sorted({n for line in lines for n in split(line)[5]
                      if n.startswith("?") and not FUNCLET.match(n)})
    table = demangle(args.undname, mangled)
    shared, near = rivals([line for path in args.evidence for line in read(path)])
    kept, dropped = [], Counter()
    for line in lines:
        why = reason(line, table, args.min_stated, shared, near)
        if why:
            dropped[why] += 1
        else:
            kept.append(line)
    if not kept:
        print(f"{args.input}: no lines left", file=sys.stderr)
        return 1
    args.output.write_bytes(("\n".join(kept) + "\n---\n").encode())
    print(json.dumps({"min_stated_bytes": args.min_stated, "kept": len(kept),
                      "dropped": dict(sorted(dropped.items()))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
