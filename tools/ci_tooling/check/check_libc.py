#!/usr/bin/env python3
# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Fail if an image has code or data of the C library in it.

The link map of an image names the archive of each section that the linker placed. This check reads
the map. It fails on the first byte that comes from the C, C++, math, WPA or mbedTLS library of the
vendor. There is no list of permitted names, and no recorded floor.

Usage:

```
python -m tools.ci_tooling.check.check_libc <map or directory>...
```

A directory stands for each `.map` file below it. A path with no map is a failure. Thus a build that
writes no map cannot pass.

Exit status: 1 for a byte of one of these libraries or for no map, and else 0.
"""

import collections
import os
import re
import sys

BANNED = re.compile(
    r"(?:^|[\\/])(lib(?:c|c_nano|g|g_nano|m|m_nano|stdc\+\+|stdc\+\+_nano|supc\+\+|supc\+\+_nano|"
    r"wpa_supplicant|mbed\w*|everest|p256m))\.a$",
    re.I,
)
# A placed section: its name, its address, its size, and archive(member). A long name has a line of its own, and the
# other fields are then on the next line.
PLACED = re.compile(r"^\s*(\S+)?\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S.*?)\(([^()]+)\)\s*$")
NAME = re.compile(r"^\s(\.\S+|COMMON)")
# These sections are not in the image: they are for a debugger.
NOT_LOADED = re.compile(r"^\.(debug|comment|xt\.|xtensa|riscv|note|stab|gnu\.warning)")
START = "Linker script and memory map"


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
            part = PLACED.match(line.rstrip())
            if not part or NOT_LOADED.match(section):
                continue
            library = BANNED.search(part[4])
            # A section with the address 0 is one that the linker took out
            if library and int(part[2], 16) and int(part[3], 16):
                found[(library[1], part[5], section)] += int(part[3], 16)
    return found if started else None


def maps_of(path):
    """Give each map at @p path: the file itself, or each .map file below a directory."""
    if os.path.isfile(path):
        return [path]
    return sorted(
        os.path.join(folder, name) for folder, _, names in os.walk(path) for name in names if name.endswith(".map")
    )


def main(argv):
    status = 0
    read = 0
    for path in argv:
        for name in maps_of(path):
            found = placed(name)
            if found is None:
                continue
            read += 1
            if not found:
                print("check_libc: OK - %s has no byte of the C library" % name)
                continue
            status = 1
            print("check_libc: %s has %d bytes of banned libraries" % (name, sum(found.values())), file=sys.stderr)
            for (library, member, section), size in found.most_common():
                print("  %6d  %s(%s) %s" % (size, library, member, section), file=sys.stderr)
    if not read:
        print("check_libc: no link map in: %s" % (" ".join(argv) or "no path"), file=sys.stderr)
        return 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
