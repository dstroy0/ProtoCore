#!/usr/bin/env python3
# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The Arduino shims of MMgr, embedded_types and idemIP.

Arduino puts only the src/ of a library on the include path, and it compiles each source under that src/. The three
dependencies keep headers outside their src/. MMgr also holds five sources of one profile, and only one of them can
link. Thus ProtoCore gives Arduino each dependency through files in its own src/:

  a header shim    at the path that an include names, under src/. It includes the real header.
  a source shim    under src/ports/arduino/, one for each source of cmake/ProtoCoreDeps.cmake. It includes the real
                   source. The other builds compile those sources from the list, and they do not compile this tree.

Each shim finds the dependency in include/ of this repository, where the submodules are. Where they are not, it finds
the dependency beside this library, where the Arduino Library Manager installs each library of `depends=`.

    gen_arduino_shims.py           writes the shims. It removes each shim that has no dependency file.
    gen_arduino_shims.py --check   exits 1 where a shim is not there, is different or is extra.
"""

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.ports import MARKER, PORTS  # noqa: E402

DEPS = os.path.join(ROOT, "include")
DEPS_CMAKE = os.path.join(ROOT, "cmake", "ProtoCoreDeps.cmake")
SOURCES = PORTS + "arduino/"

# The header directories of each dependency, and the prefix that an include of a header in it names.
HEADER_DIRS = (
    ("embedded_types", "include", ""),
    ("MMgr", "include", ""),
    ("MMgr", "src", ""),
    ("idemIP", "src", "src/"),
    ("arith", "src", ""),
)
# The sources of each dependency that ProtoCore builds, by the name of their list in cmake/ProtoCoreDeps.cmake.
SOURCE_LISTS = (
    ("MMgr", "PROTOCORE_MMGR_SOURCES"),
    ("idemIP", "PROTOCORE_IDEMIP_SOURCES"),
    ("arith", "PROTOCORE_ARITH_SOURCES"),
)


def deps_list(name):
    """The quoted entries of the set(name ...) of cmake/ProtoCoreDeps.cmake, in their order."""
    with open(DEPS_CMAKE, encoding="utf-8") as handle:
        block = re.search(r"^set\(" + name + r"\b(.*?)\)", handle.read(), re.MULTILINE | re.DOTALL)
    return re.findall(r'"([^"]+)"', block.group(1))


def version():
    """The version of library.properties."""
    with open(os.path.join(ROOT, "library.properties"), encoding="utf-8") as handle:
        return re.search(r"^version=(\S+)", handle.read(), re.MULTILINE).group(1)


def headers(library, folder):
    """Each header under include/<library>/<folder>/, as a path relative to that folder, in sorted order."""
    base = os.path.join(DEPS, library, folder)
    found = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for name in filenames:
            if name.endswith(".h"):
                found.append(os.path.relpath(os.path.join(dirpath, name), base).replace("\\", "/"))
    return sorted(found)


def text(shim, target, kind):
    """The text of the shim at the repo path @p shim, which includes the dependency file @p target."""
    up = "../" * shim.count("/")
    inside = up + "include/" + target
    beside = up + "../" + target
    return (
        "// ProtoCore v%s - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>\n"
        "// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception\n"
        "//\n"
        "// %s.\n"
        "// The Arduino %s shim of %s.\n"
        '#if __has_include("%s")\n'
        '#include "%s"\n'
        "#else\n"
        '#include "%s"\n'
        "#endif\n"
    ) % (version(), MARKER, kind, target, inside, inside, beside)


def shims():
    """Each shim, as a map of its repo path to its text."""
    found = {}
    for library, folder, prefix in HEADER_DIRS:
        for header in headers(library, folder):
            shim = "src/" + prefix + header
            found[shim] = text(shim, library + "/" + folder + "/" + header, "header")
    for library, name in SOURCE_LISTS:
        for source in deps_list(name):
            shim = SOURCES + library + "/" + source
            found[shim] = text(shim, library + "/src/" + source, "source")
    return found


def on_disk():
    """Each file under src/ that holds the marker, as a repo path."""
    found = set()
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, "src")):
        for name in filenames:
            if not name.endswith((".h", ".c")):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8", errors="replace") as handle:
                if MARKER in handle.read(512):
                    found.add(os.path.relpath(path, ROOT).replace("\\", "/"))
    return found


def read(path):
    """The text of the repo path @p path, or None where it does not exist."""
    full = os.path.join(ROOT, path)
    if not os.path.exists(full):
        return None
    with open(full, encoding="utf-8", newline="") as handle:
        return handle.read()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 where a shim is missing, different or extra")
    args = parser.parse_args(argv)
    want = shims()
    extra = sorted(on_disk() - set(want))
    stale = sorted(path for path, body in want.items() if read(path) != body)
    if args.check:
        for path in stale:
            print("gen_arduino_shims: missing or different: " + path)
        for path in extra:
            print("gen_arduino_shims: extra: " + path)
        if stale or extra:
            print("gen_arduino_shims: run python tools/ci_tooling/generate/gen_arduino_shims.py")
            return 1
        print("gen_arduino_shims: OK - %d shims" % len(want))
        return 0
    for path in stale:
        full = os.path.join(ROOT, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(want[path])
    for path in extra:
        os.remove(os.path.join(ROOT, path))
    print("gen_arduino_shims: wrote %d, removed %d, %d shims" % (len(stale), len(extra), len(want)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
