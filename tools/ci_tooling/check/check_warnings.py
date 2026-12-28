#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Fail on a warning of GCC or of Clang in a source or a header of src/.

Each source has one compile for each compiler, with the flags of the host env that turns on most of its features. The
warnings are those that idemIP builds with. The headers of the dependencies are system headers here, because each
dependency has a check of its own. There is no list of permitted warnings, and no recorded count.

```
python -m tools.ci_tooling.check.check_warnings <host build directory>
```

Exit status: 1 for a warning, for a source that does not compile, or for no source, and else 0.
"""

import concurrent.futures
import functools
import os
import re
import subprocess
import sys

from tools.ci_tooling.trace import machine, matrix, wcet

COMPILERS = ("gcc-13", "clang")
OPTIONS = (
    "-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-align -Wundef "
    # EMBED_CALL and the log macros take no more than one argument at the end. Each compiler of the library has that form.
    "-Wno-variadic-macros -Wno-gnu-zero-variadic-macro-arguments "
    # The page of the web interface is one text, which is longer than the least that C99 asks of a compiler.
    "-Wno-overlength-strings "
    # A log frame has no use in a build whose log level is above its message.
    "-Wno-unneeded-internal-declaration"
).split()
PLACE = re.compile(r"^(\S+?):(\d+):\d+: (warning|error): (.*)$")


def words_for(words, compiler):
    """The words of one check: no object, no optimizer, and the headers of the dependencies as system headers."""
    out = [compiler]
    for word in words[1:]:
        if word in ("-w", "-g") or word.startswith(("-flto", "-fno-lto", "-O")):
            continue
        if word.startswith("-I") and "/deps/" in os.path.normpath(word[2:]).replace(os.sep, "/") + "/":
            out += ["-isystem", word[2:]]
        else:
            out.append(word)
    return out + ["-O1", "-fsyntax-only"] + list(OPTIONS)


def places_in(text, root):
    """{(path from the root, line, message)} of the warnings and the errors that a compiler prints."""
    out = set()
    for line in text.splitlines():
        found = PLACE.match(line)
        if found:
            path = os.path.relpath(os.path.normpath(found.group(1)), root).replace(os.sep, "/")
            # A header of the library can include one of a dependency by its path, which -isystem does not cover.
            if not path.startswith("deps/") or found.group(3) == "error":
                out.add((path, int(found.group(2)), f"{found.group(3)}: {found.group(4)}"))
    return out


def check_one(root, job):
    compiler, (path, _, words, folder) = job
    done = subprocess.run(
        words_for(words, compiler), cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False
    )
    found = places_in(done.stdout.decode("utf-8", "replace"), root)
    if done.returncode and not found:
        found = {(path, 0, f"error: {compiler} ends with {done.returncode}")}
    return {(*one, compiler) for one in found}


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    build = os.path.abspath(argv[0])
    rows = wcet.host_rows(build, os.path.join(os.path.dirname(build), "warnings"), ("src/",))
    if not rows:
        print("check_warnings: the build has no source of src/")
        return 1
    jobs = [(compiler, row) for compiler in COMPILERS for row in rows]
    with concurrent.futures.ThreadPoolExecutor(machine.WORKERS) as pool:
        found = set().union(*pool.map(functools.partial(check_one, matrix.ROOT), jobs))
    by_place = {}
    for path, line, text, compiler in found:
        by_place.setdefault((path, line, text), []).append(compiler)
    for (path, line, text), compilers in sorted(by_place.items()):
        print(f"{path}:{line}: {text} ({' and '.join(sorted(compilers))})")
    print(f"check_warnings: {len(rows)} sources, {' and '.join(COMPILERS)}, {len(by_place)} warnings")
    return 1 if by_place else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
