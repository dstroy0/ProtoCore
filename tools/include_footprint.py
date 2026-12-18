#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""
include_footprint.py - map the std/Arduino header dependency surface of src/.

The tool reads each ``#include`` in ``src/``. It finds the standard-library and Arduino
symbols that each file uses, and it reports the dependency footprint. The report gives each
file (what it needs and what it declares). It also gives the totals (each header, and the
count of files that include it).

It also reports include-what-you-use gaps. A gap is a symbol with no
reachable header that gives it, or a system header that the file includes and does not use.
Each file includes its own std headers, and no umbrella header does it for the file.

A table gives the specific symbols that this codebase uses from each portable header. A used
symbol has its header when ANY header that gives it is reachable. The file can include that
header directly, or through its own project headers. The walk of the project include graph
stops at a cycle.

The tool uses only the standard library. Run it from any directory:

    python -m tools.include_footprint
    python -m tools.include_footprint --per-file
    python -m tools.include_footprint --issues
    python -m tools.include_footprint --json

The first form gives the totals and the gaps. The --per-file form gives each file.

The --issues form gives only the files with gaps. The --json form gives the data as JSON.

The exit code is 1 when --issues or --check finds a header that a file needs and does not
include. Else it is 0.
"""

import argparse
import json
import re
import sys
from pathlib import Path

from tools import findroot

ARDUINO_H = "Arduino.h"
STDDEF_H = "stddef.h"
STDINT_H = "stdint.h"
STDIO_H = "stdio.h"
STRING_H = "string.h"
TIME_H = "time.h"

# Portable headers and the specific symbols this library uses from each. More than one
# header can give a symbol: stddef.h gives size_t, and string.h, stdio.h and time.h also
# give it. The footprint of a file names the first header of the list. Each other header
# of the list also gives the symbol.
SYMBOL_PROVIDERS = [
    # (a regex that matches a use of the symbol, [providers, primary first]).
    # A type matches as a bare word. A function needs a call "(" after it, and no member or
    # identifier before it. Thus a struct field `exp`, an AES "round" counter and
    # `Serial.printf` are not libc calls.
    (r"\b(?:u?int(?:8|16|32|64)_t|u?int_(?:least|fast)(?:8|16|32|64)_t|u?intptr_t|u?intmax_t)\b", [STDINT_H]),
    (r"\bsize_t\b", [STDDEF_H, STRING_H, STDIO_H, TIME_H]),
    (r"\bptrdiff_t\b", [STDDEF_H]),
    (r"\bNULL\b", [STDDEF_H, STRING_H, STDIO_H, TIME_H]),
    (
        r"(?<![.\w])(?:memcpy|memmove|memset|memcmp|memchr|strlen|strnlen|strcmp|strncmp"
        r"|strcasecmp|strncasecmp|strchr|strrchr|strstr|strncpy|strcpy|strncat"
        r"|strcat|strtok|strdup)\s*\(",
        [STRING_H],
    ),
    (r"(?<![.\w])(?:snprintf|vsnprintf|sscanf|vsscanf|sprintf|printf|vprintf|fprintf|puts)\s*\(", [STDIO_H]),
    (r"\bva_list\b|(?<![.\w])(?:va_start|va_end|va_arg|va_copy)\s*\(", ["stdarg.h"]),
    (
        r"(?<![.\w])(?:sqrtf|sqrt|powf|pow|fabsf|fabs|roundf|round|floorf|floor|ceilf|ceil"
        r"|expf|exp|logf|log|log10f|sinf|cosf|tanf|atan2f|fmodf|fmaxf|fminf)\s*\(",
        ["math.h"],
    ),
    (r"(?<![.\w])assert\s*\(", ["assert.h"]),
    (r"\btime_t\b|\bstruct\s+tm\b|(?<![.\w])(?:gmtime_r|localtime_r|strftime|mktime)\s*\(", [TIME_H]),
    # Arduino.h - guarded by ARDUINO in the sources; still part of the footprint.
    (
        r"\bSerial\b|\bString\b|(?<![.\w])(?:millis|micros|delayMicroseconds|delay"
        r"|pinMode|digitalWrite|digitalRead|analogRead|analogWrite)\s*\(",
        [ARDUINO_H],
    ),
]
SYMBOL_PROVIDERS = [(re.compile(pat), heads) for pat, heads in SYMBOL_PROVIDERS]

# Each header that this tool knows. It tells an "unused system include" from a header
# that the tool does not know, such as a vendor SDK header.
KNOWN_STD_HEADERS = {
    STDDEF_H,
    STDINT_H,
    STRING_H,
    STDIO_H,
    "stdarg.h",
    "math.h",
    "assert.h",
    TIME_H,
    ARDUINO_H,
}

# Platform umbrella headers that include the C std headers below.
# The ESP32 Arduino core and the native test mock (test/core_setup/hal/host/Arduino.h) both
# give these. Thus a file that reaches Arduino.h has them without a direct include. Then a
# symbol that only Arduino.h gives is not a false "missing include". A direct std include
# that the file does not need still shows as an unused include.
PLATFORM_UMBRELLAS = {
    ARDUINO_H: {STDDEF_H, STDINT_H, STRING_H, STDIO_H},
}

SRC_EXTS = {".h", ".hpp", ".c", ".cpp", ".cc", ".ino"}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+(?:"([^"]+)"|<([^>]+)>)')
# Strip // and /* */ comments and "..." / '...' literals. Thus a symbol in prose or in a
# string is not a real dependency.
STRIP_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def strip_noise(code):
    return STRIP_RE.sub(" ", code)


def parse_file(path):
    """Return (system_includes, project_includes, symbol_uses) for one file.

    symbol_uses maps a used symbol's provider-list (as a tuple) to the set of
    concrete tokens seen. Thus we can report what drove each header requirement.
    """
    raw = path.read_text(encoding="utf-8", errors="replace")
    system_incs = []
    project_incs = []
    for line in raw.splitlines():
        m = INCLUDE_RE.match(line)
        if not m:
            continue
        if m.group(1) is not None:
            project_incs.append(m.group(1))
        else:
            system_incs.append(m.group(2))

    body = strip_noise(raw)
    # The primary header -> (its providers, the set of matched tokens).
    uses = {}
    for rx, providers in SYMBOL_PROVIDERS:
        # Each pattern has no capture group. Thus findall gives the matched text.
        found = set(rx.findall(body))
        if found:
            uses[providers[0]] = (tuple(providers), uses.get(providers[0], (tuple(providers), set()))[1] | found)
    return system_incs, project_incs, uses


def resolve_project_include(inc, including_file, src_root):
    """Map a "..." include to a real file: try relative to the includer, then src/."""
    for base in (including_file.parent, src_root):
        cand = base / inc
        if cand.is_file():
            return cand.resolve()
    return None


def build_index(src_root):
    files = sorted(p for p in src_root.rglob("*") if p.suffix in SRC_EXTS and p.is_file())
    index = {}
    for p in files:
        sysi, proji, uses = parse_file(p)
        index[p.resolve()] = {
            "path": p,
            "system": sysi,
            "project": proji,
            "uses": uses,  # primary_header -> (providers_tuple, tokens)
        }
    return index


def reachable_system_headers(start, index, src_root):
    """System headers available to `start` directly or via its project includes."""
    seen = set()
    stack = [start]
    avail = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        info = index.get(cur)
        if not info:
            continue
        avail.update(info["system"])
        for inc in info["project"]:
            tgt = resolve_project_include(inc, info["path"], src_root)
            if tgt and tgt not in seen:
                stack.append(tgt)
    for umbrella, provided in PLATFORM_UMBRELLAS.items():
        if umbrella in avail:
            avail |= provided
    return avail


def analyze(index, src_root):
    report = {}
    for key, info in index.items():
        avail = reachable_system_headers(key, index, src_root)
        own_system = set(info["system"])
        missing = []  # symbol-driven header not reachable at all
        for primary, (providers, tokens) in sorted(info["uses"].items()):
            if not any(h in avail for h in providers):
                missing.append(
                    {
                        "header": primary,
                        "alt": [h for h in providers if h != primary],
                        "tokens": sorted(tokens),
                    }
                )
        # A std header that the file includes directly, and whose symbols it does not use.
        used_primaries = set(info["uses"].keys())
        used_any = set()
        for primary, (providers, _t) in info["uses"].items():
            used_any.update(providers)
        unused = sorted(h for h in own_system if h in KNOWN_STD_HEADERS and h not in used_any)
        report[key] = {
            "path": str(info["path"]).replace("\\", "/"),
            "footprint": sorted(used_primaries),
            "system_includes": sorted(own_system),
            "project_includes": list(info["project"]),
            "missing": missing,
            "unused_system": unused,
        }
    return report


def rel(path_str, src_root):
    try:
        return str(Path(path_str).resolve().relative_to(src_root.parent)).replace("\\", "/")
    except ValueError:
        return path_str


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", default=None, help="src/ root (default: <repo>/src)")
    ap.add_argument("--per-file", action="store_true", help="full per-file breakdown")
    ap.add_argument("--issues", action="store_true", help="list only files with IWYU gaps; exit 1 if any missing")
    ap.add_argument("--check", action="store_true", help="exit 1 if any file has a missing include (CI gate)")
    ap.add_argument("--json", action="store_true", help="machine-readable dump")
    args = ap.parse_args(argv)

    repo_root = Path(findroot.root())
    src_root = Path(args.src).resolve() if args.src else (repo_root / "src")
    if not src_root.is_dir():
        print(f"src root not found: {src_root}", file=sys.stderr)
        return 2

    index = build_index(src_root)
    report = analyze(index, src_root)
    rows = [report[k] for k in sorted(report, key=lambda k: report[k]["path"])]

    if args.json:
        print(json.dumps(rows, indent=2))
        return 0

    n_missing = sum(1 for r in rows if r["missing"])
    n_unused = sum(1 for r in rows if r["unused_system"])

    # Aggregate: for each modeled header, how many files use its symbols and how
    # many include it directly.
    use_count = {}
    inc_count = {}
    for r in rows:
        for h in r["footprint"]:
            use_count[h] = use_count.get(h, 0) + 1
        for h in r["system_includes"]:
            if h in KNOWN_STD_HEADERS:
                inc_count[h] = inc_count.get(h, 0) + 1

    if args.issues or args.check:
        for r in rows:
            if not (r["missing"] or (args.issues and r["unused_system"])):
                continue
            print(rel(r["path"], src_root))
            for m in r["missing"]:
                alt = f" (or {', '.join(m['alt'])})" if m["alt"] else ""
                print(f"    MISSING  {m['header']}{alt}  <- {', '.join(m['tokens'][:8])}")
            if args.issues:
                for h in r["unused_system"]:
                    print(f"    unused   {h}")
        print(f"\n{n_missing} file(s) with a missing include, {n_unused} with an unused std include.")
        return 1 if n_missing else 0

    if args.per_file:
        for r in rows:
            print(rel(r["path"], src_root))
            print(f"    footprint : {', '.join(r['footprint']) or '(none)'}")
            print(f"    includes  : {', '.join(r['system_includes']) or '(none)'}")
            for m in r["missing"]:
                print(f"    MISSING   : {m['header']}  <- {', '.join(m['tokens'][:8])}")
            for h in r["unused_system"]:
                print(f"    unused    : {h}")
        print()

    print("=== std/Arduino header footprint across src/ ===")
    print(f"{'header':<12} {'used-by':>8} {'included':>9}")
    for h in sorted(KNOWN_STD_HEADERS):
        print(f"{h:<12} {use_count.get(h, 0):>8} {inc_count.get(h, 0):>9}")
    print(f"\nfiles scanned: {len(rows)}   missing-include: {n_missing}   unused-std-include: {n_unused}")
    if n_missing:
        print("run with --issues to see the missing includes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
