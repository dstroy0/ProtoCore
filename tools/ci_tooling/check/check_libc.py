#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Fail if an image has code or data of the C library in it, or if a host object calls that library.

The link map of an image names the archive of each section that the linker placed. This check reads
the map. It fails on the first byte that comes from the C, C++, math, WPA or mbedTLS library of the
vendor. There is no list of permitted names, and no recorded floor.

The ROM of a die has functions of the C library too. The linker files of the vendor give their names an
address there, and then no archive member shows it. The map has the last address of each name, and its cross
reference table has the callers. An object that calls a name of rom_libc_names.txt at such an address is a
failure.

Usage:

```
python -m tools.ci_tooling.check.check_libc <map or directory>...
python -m tools.ci_tooling.check.check_libc --objects <host build directory>
```

A directory stands for each `.map` file below it. A path with no map is a failure. Thus a build that
writes no map cannot pass.

The second form compiles each source of src/ one time, with the flags of its host env. It reads the names
that the object does not define. A name of the C library or of the math library is a failure. A source
scan does not see the calls that the compiler adds, and this form does. The objects have no link-time
optimization, because `nm` reads no name of the compiler from such an object. They have no stack
protector, which is a setting of the distribution and not of this library.

Exit status: 1 for a byte or a call of one of these libraries, or for no input, and else 0.
"""

import collections
import concurrent.futures
import functools
import os
import re
import shlex
import subprocess
import sys

BANNED = re.compile(
    r"(?:^|[\\/])(lib(?:c|c_nano|g|g_nano|m|m_nano|stdc\+\+|stdc\+\+_nano|supc\+\+|supc\+\+_nano|"
    r"wpa_supplicant|mbed\w*|tfpsacrypto|builtin|everest|p256m))\.a$",
    re.I,
)
# A placed section: its name, its address, its size, and archive(member). A long name has a line of its own, and the
# other fields are then on the next line.
HEX = re.compile(r"0x[0-9a-f]+")
NAME = re.compile(r"^\s(\.\S+|COMMON)")
# These sections are not in the image: they are for a debugger.
NOT_LOADED = re.compile(r"^\.(debug|comment|xt\.|xtensa|riscv|note|stab|gnu\.warning)")
START = "Linker script and memory map"
# The first part of a map: a member at the start of a line, and then who asked for it, with the symbol. The two are on
# one line where the name of the member is short.
# A name that a linker file gives a fixed address, or the value of another name.
ASSIGNED = re.compile(r"^\s+(?:\[!provide\]|0x[0-9a-f]+)\s+(?:PROVIDE \()?(\w+) = (\w+)\)?\s*$")
REFERENCES = "Cross Reference Table"
# The archives of the C library. A call from one of them counts only when the image has the member that calls.
OF_LIBC = re.compile(r"[\\/]lib(?:c|c_nano|g|g_nano|m|m_nano)\.a\(")
ROM_NAMES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rom_libc_names.txt")
# The member of an archive: its name in parentheses, with a space or the end behind it.
MEMBER = re.compile(r"\(([^()]+)\)(?=\s|$)")


def placed_part(line):
    """The address, the size, the archive and the member of a placed section, or None. The name of the section can be there."""
    member = MEMBER.search(line)
    while member and member.end() != len(line):
        member = MEMBER.search(line, member.end())
    if not member or not line.startswith((" ", ".", "COMMON")):
        return None
    words = line[: member.start()].split(None, 3)
    if words and not HEX.fullmatch(words[0]):
        words = words[1:]
    else:
        words = line[: member.start()].split(None, 2)
    if len(words) != 3 or not HEX.fullmatch(words[0]) or not HEX.fullmatch(words[1]):
        return None
    return words[0], words[1], words[2], member[1]


def member_start(line):
    """The archive, the member and the rest of a line that starts with a member, or None."""
    member = MEMBER.search(line)
    if not member or not member.start() or line[0].isspace():
        return None
    return line[: member.start()], member[1], line[member.end() :].strip()


def placed(path):
    """Give {(library, member, section): bytes} of the map at @p path, or None for a file that is not a map."""
    found = collections.Counter()
    started = False
    section = ""
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if not started:
                started = line.startswith(START)
                continue
            name = NAME.match(line)
            section = name[1] if name else section
            part = placed_part(line.rstrip())
            if not part or NOT_LOADED.match(section):
                continue
            library = BANNED.search(part[2])
            # A section with the address 0 is one that the linker took out
            if library and int(part[0], 16) and int(part[1], 16):
                found[(library[1], part[3], section)] += int(part[1], 16)
    return found if started else None


def from_rom(path):
    """Give {name: its callers} for each C library function that the image of the map at @p path takes from the ROM."""
    with open(ROM_NAMES, encoding="utf-8") as source:
        names = {line.strip() for line in source if not line.startswith("#")}
    value = {}
    callers = {}
    table = False
    name = ""
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if not table:
                table = line.startswith(REFERENCES)
                given = ASSIGNED.match(line)
                if given and given[1] in names and "[!provide]" not in line:
                    value[given[1]] = given[2]
                continue
            row = line.split(None, 1)
            if row and not line[0].isspace():
                name = row[0]
            place = row[1] if row and not line[0].isspace() and len(row) == 2 else line
            if name in value and place.strip() and not OF_LIBC.search(place):
                callers.setdefault(name, []).append(os.path.basename(place.strip().replace("\\", "/")))
    return {name: found for name, found in callers.items() if value[name].startswith("0x4")}


def askers(path):
    """Give {archive(member): the object and the symbol that asked for it} of the map at @p path."""
    found = {}
    member = ""
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if line.startswith(START):
                break
            start = member_start(line.rstrip())
            if start:
                member = "%s(%s)" % (os.path.basename(start[0].replace("\\", "/")), start[1])
                if start[2]:
                    found.setdefault(member, start[2])
            elif member and line.startswith(" ") and line.strip():
                found.setdefault(member, line.strip())
    return found


def chain(member, found):
    """Give the objects that lead to @p member, the nearest one first."""
    seen = []
    while member in found and len(seen) < 6:
        seen.append(os.path.basename(found[member].replace("\\", "/")))
        inside = re.match(r"\S+\.a\([^()]+\)", seen[-1])
        member = inside[0] if inside else ""
    return " < ".join(seen)


def maps_of(path):
    """Give each map at @p path: the file itself, or each .map file below a directory."""
    if os.path.isfile(path):
        return [path]
    return sorted(
        os.path.join(folder, name) for folder, _, names in os.walk(path) for name in names if name.endswith(".map")
    )


def run(words, where):
    """Run @p words in @p where. Give its output, or None when it fails."""
    done = subprocess.run(words, cwd=where, capture_output=True, text=True, check=False)
    if done.returncode:
        print("check_libc: %s\n%s" % (" ".join(words), done.stderr[-800:]), file=sys.stderr)
        return None
    return done.stdout


def library_names():
    """The names that the C library and the math library of this host define."""
    names = set()
    for library in ("libc.so.6", "libm.so.6"):
        path = run(["gcc", "-print-file-name=" + library], None)
        listing = run(["nm", "-D", "--defined-only", path.strip()], None)
        names |= {line.split()[-1].split("@")[0] for line in listing.splitlines()}
    return names


@functools.lru_cache(maxsize=None)
def included_by(test):
    """The sources of src/ that the test file @p test includes. A test does that to reach a static function."""
    root = test.rpartition("/test/")[0]
    try:
        with open(test, encoding="utf-8", errors="replace") as handle:
            names = re.findall(r'^#include "(\S+\.c)"', handle.read(), re.M)
    except OSError:
        return []
    return [path for path in ("%s/src/%s" % (root, name) for name in names) if os.path.isfile(path)]


def compiles_in(listing):
    """Give (source, command) for each compile of the listing.

    A source that a test includes has no command of its own. Thus it gets the one of that test, with its own name."""
    for line in listing.splitlines():
        found = re.search(r" -c (\S+\.c)$", line)
        if found:
            path = found[1]
            yield path, line
            if "/test/" in path and not re.search(r"/(deps|\.pio)/", path):
                for source in included_by(path):
                    yield source, line[: -len(path)] + source


def commands_of(listing):
    """Give {source: command} for the sources of src/. The longest command of a source has the most features on."""
    chosen = {}
    for path, command in compiles_in(listing):
        if (
            "/src/" in path
            and not re.search(r"/(deps|include|test|\.pio)/", path)
            and len(command) > len(chosen.get(path, ""))
        ):
            chosen[path] = command
    return chosen


def object_command(line, target, compiler=None):
    """The words of @p line with the object at @p target, no link-time optimization and no dependency file."""
    words = [word for word in shlex.split(line) if not word.startswith("-flto") and word != "-fno-fat-lto-objects"]
    for flag in ("-MF", "-MT"):
        if flag in words:
            at = words.index(flag)
            del words[at : at + 2]
    words = [word for word in words if word != "-MD"] + ["-fno-stack-protector"]
    words[words.index("-o") + 1] = target
    if compiler:
        words[0] = compiler
    return words


def check_objects(where, compiler=None):
    """Compile each source of src/ from the build at @p where, and refuse a call of the C library."""
    listing = run(["ninja", "-C", where, "-t", "commands"], None)
    sources = commands_of(listing or "")
    if not sources:
        print("check_libc: no source of src/ in the build at %s" % where, file=sys.stderr)
        return 1
    names = library_names()
    out = os.path.abspath(os.path.join(where, "check_libc"))
    os.makedirs(out, exist_ok=True)

    def calls(item):
        number, (source, line) = item
        target = os.path.join(out, "%d.o" % number)
        if run(object_command(line, target, compiler), where) is None:
            return source, None
        return source, {row.split()[-1] for row in run(["nm", "-u", target], where).splitlines()} & names

    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(calls, enumerate(sorted(sources.items()))))
    bad = [(source, found) for source, found in results if found is None or found]
    for source, found in bad:
        reason = "does not compile" if found is None else "calls " + ", ".join(sorted(found))
        print("check_libc: %s %s" % (source, reason), file=sys.stderr)
    if not bad:
        print("check_libc: OK - none of the %d host objects calls the C library" % len(results))
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--objects"]:
        return check_objects(*argv[1:])
    status = 0
    read = 0
    for path in argv:
        for name in maps_of(path):
            found = placed(name)
            if found is None:
                continue
            read += 1
            taken = from_rom(name)
            for function, callers in sorted(taken.items()):
                status = 1
                print("check_libc: %s takes %s from the ROM for %s" % (name, function, callers[0]), file=sys.stderr)
            if not found and not taken:
                print("check_libc: OK - %s has no byte of the C library" % name)
                continue
            if not found:
                continue
            status = 1
            print("check_libc: %s has %d bytes of banned libraries" % (name, sum(found.values())), file=sys.stderr)
            for (library, member, section), size in found.most_common():
                print("  %6d  %s(%s) %s" % (size, library, member, section), file=sys.stderr)
            asked = askers(name)
            for member in sorted({"%s.a(%s)" % key[:2] for key in found}):
                print("  %s comes from: %s" % (member, chain(member, asked)), file=sys.stderr)
    if not read:
        print("check_libc: no link map in: %s" % (" ".join(argv) or "no path"), file=sys.stderr)
        return 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
