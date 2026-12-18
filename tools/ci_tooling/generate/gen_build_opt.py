#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate a build_opt.h next to every example that needs feature flags.

Arduino IDE has no build_flags field, and a `#define` in the .ino does not reach the
library .cpp files, which compile apart from it. A file named `build_opt.h` in the sketch
folder does reach them: the IDE gives its contents to each compilation unit, the library
sources too. Thus each example that a `pio ci` build enables with `-D` flags gets a matching
build_opt.h, and it builds in Arduino IDE with no change.

The source of truth is the first `build_flags=...` line in the README.md of each example.
tools/ci_tooling/generate/example_footprints.py reads the same line. Run this again after the
flags of an example change. The CI check fails when a committed build_opt.h does not match.

    python -m tools.ci_tooling.generate.gen_build_opt            # write and prune the files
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


def flags_for(example_dir):
    """Ordered list of -D flags from the example README's first build_flags line."""
    readme = os.path.join(example_dir, "README.md")
    if not os.path.exists(readme):
        return []
    with open(readme, encoding="utf-8", errors="replace") as fh:
        m = FLAGS_RE.search(fh.read())
    return DEF_RE.findall(m.group(1)) if m else []


def wanted():
    """Map example dir -> desired build_opt.h text (empty string = no file wanted)."""
    out = {}
    for ino in glob.glob(os.path.join(EX, "**", "*.ino"), recursive=True):
        if "managed_components" in ino.replace(os.sep, "/").split("/"):
            continue  # vendored IDF component sketches, not this project's examples
        d = os.path.dirname(ino)
        defs = flags_for(d)
        out[d] = ("\n".join(defs) + "\n") if defs else ""
    return out


def main():
    # Each tool of tools/ci_tooling/ takes `--check` (see tools/ci_tooling/README.md).
    check = "--check" in sys.argv[1:]
    stale, wrote, pruned = [], 0, 0
    for d, text in sorted(wanted().items()):
        path = os.path.join(d, "build_opt.h")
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
        if text:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            wrote += 1
        else:
            # The file is there, because an empty want with no file matches cur above.
            os.remove(path)
            pruned += 1
    if check:
        if stale:
            print("build_opt.h out of date; run: python -m tools.ci_tooling.generate.gen_build_opt")
            for s in stale:
                print("  ", s)
            sys.exit(1)
        print("build_opt.h files up to date")
    else:
        print("build_opt.h: wrote %d, pruned %d" % (wrote, pruned))


if __name__ == "__main__":
    main()
