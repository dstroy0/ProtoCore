#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate build_opt.h and protocore_lto.specs next to every example.

Arduino IDE has no build_flags field, and a `#define` in the .ino does not reach the
library .cpp files, which compile apart from it. A file named `build_opt.h` in the sketch
folder does reach them: the IDE gives its contents to each compilation unit, the library
sources too. Thus each example gets a build_opt.h with the `-D` flags of its `pio ci` build, and it builds in
Arduino IDE with no change.

Each build_opt.h also turns the optimization at the link on. MMgr needs it, because the linker then puts the word access
of MMgr into the loops of the other files. The ESP32 core gives -fno-lto to each link, and the linker then has no plugin.
The file protocore_lto.specs gives the plugin back, and library.properties names that file in its ldflags. The Arduino
builder reads ldflags where precompiled=true and src/<die>/ holds an archive. That archive is empty.

The source of truth is the first `build_flags=...` line in the README.md of each example.
tools/ci_tooling/generate/example_footprints.py reads the same line. Run this again after the
flags of an example change. The CI check fails when a committed build_opt.h does not match.

Each example states its number of TCP connections with -DMAX_CONNS=N. The tool stops on an example that does not.

    python -m tools.ci_tooling.generate.gen_build_opt            # write the files
    python -m tools.ci_tooling.generate.gen_build_opt --check    # CI gate: fail on a stale file
"""

import glob
import os
import re
import sys
from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
EX = os.path.join(ROOT, "examples")
FLAGS_RE = re.compile(r'build_flags=([^"]*)"')
DEF_RE = re.compile(r"-D\S+")
CONNS_RE = re.compile(r"-DMAX_CONNS=[1-9]\d*")
LTO_FLAGS = ["-flto=auto", "-ffat-lto-objects"]
# The options that the driver of GCC gives to the linker for its plugin where -fno-lto is absent.
LTO_SPECS = (
    "*link:\n"
    "+ -plugin %(linker_plugin_file) -plugin-opt=%(lto_wrapper) -plugin-opt=-fresolution=%u.res "
    "%{!nostdlib:%{!nodefaultlibs:%:pass-through-libs(%(link_gcc_c_sequence))}}\n\n"
)


def flags_for(example_dir):
    """Ordered list of -D flags from the example README's first build_flags line."""
    readme = os.path.join(example_dir, "README.md")
    if not os.path.exists(readme):
        return []
    with open(readme, encoding="utf-8", errors="replace") as fh:
        m = FLAGS_RE.search(fh.read())
    return DEF_RE.findall(m.group(1)) if m else []


def wanted():
    """Map the path of each file to the text that it must have."""
    out = {}
    for ino in glob.glob(os.path.join(EX, "**", "*.ino"), recursive=True):
        if "managed_components" in ino.replace(os.sep, "/").split("/"):
            continue  # vendored IDF component sketches, not this project's examples
        d = os.path.dirname(ino)
        out[os.path.join(d, "build_opt.h")] = "\n".join(flags_for(d) + LTO_FLAGS) + "\n"
        out[os.path.join(d, "protocore_lto.specs")] = LTO_SPECS
    return out


def without_connections():
    """List each example whose flags do not state the number of TCP connections."""
    opts = [path for path in sorted(wanted()) if path.endswith("build_opt.h")]
    folders = [os.path.dirname(path) for path in opts]
    return [d for d in folders if not any(CONNS_RE.fullmatch(flag) for flag in flags_for(d))]


def main():
    # Each tool of tools/ci_tooling/ takes `--check` (see tools/ci_tooling/README.md).
    check = "--check" in sys.argv[1:]
    bare = without_connections()
    if bare:
        print("no -DMAX_CONNS=N in the build_flags of the README:")
        for d in bare:
            print("  ", os.path.relpath(d, ROOT).replace(os.sep, "/"))
        sys.exit(1)
    stale, wrote = [], 0
    for path, text in sorted(wanted().items()):
        cur = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                cur = fh.read()
        # The compare ignores CRLF. Thus a CRLF checkout does not report a false difference.
        if cur.replace("\r\n", "\n") == text:
            continue
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        if check:
            stale.append(rel)
            continue
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        wrote += 1
    if check:
        if stale:
            print("build_opt.h out of date; run: python -m tools.ci_tooling.generate.gen_build_opt")
            for s in stale:
                print("  ", s)
            sys.exit(1)
        print("build_opt.h files up to date")
    else:
        print("build_opt.h: wrote %d files" % wrote)


if __name__ == "__main__":
    main()
