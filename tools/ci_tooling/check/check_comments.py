#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The comment law, mechanically.

docs/SRCBANNED.md states the comment law. A comment tells in plain language what the
code does, and how it does it. It does not tell why the code exists or why it works.
It holds no history, no justification, no comparison with another way, and no
measurement.

check_src_banned.py does not read comments. This checker reads them. It finds the
families of story comment that a regex can find.

One is a benchmark number in a comment. The other is a sentence about code that is not there. A number is stale when
the code or the compiler changes. A history clause tells of something that a reader
cannot see. Neither tells what the code below it does.

It also finds each file name in a comment that no file of the repository and of its submodules has. A
file that a vendor ships is in VENDOR_FILES. File-header blocks are not exempt from this rule.

The option --files reads only the file names, and it has no baseline.

A checker cannot decide three things, and this checker does not try. These are whether
a description is accurate, whether it is too long, and whether prose with none of these
markers is a justification. A review decides them.

Exempt: everything outside src/, because the walk reads only src/. Thus docs/, test/,
examples/ and ports/ are exempt. Also exempt: file-header Doxygen blocks;
@param / @return / @brief lines; SPDX and license headers; the PROTOCORE_ALLOW_* and NOSONAR
justification markers the other checkers require.

  python -m tools.ci_tooling.check.check_comments --all      # report, honor the baseline
  python -m tools.ci_tooling.check.check_comments --save     # re-record the floor after a sweep
"""

import os
import re
import sys

from tools.ci_tooling.lib import baseline
from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
SRC = os.path.join(ROOT, "src")

# A measurement: a figure that was true of one build on one die on one day.
#
# A bare time unit is NOT enough. "a ~40-200 ms delayed-ACK stall" is a fact about TCP that
# is true on each target. "waits 2 ms" is what the code does. Neither is stale when the
# compiler changes. A figure from one chip is stale. Thus the pattern wants a measurement
# word, a unit that only a profiler gives (cycles), or a comparison with another implementation.
MEASURED = re.compile(
    r"\b(?:measured|benchmark(?:ed)?|bisected on-device)\b"
    r"|\b\d[\d,._]*\s*(?:cycles?|cyc)\b"
    r"|\b\d+(?:\.\d+)?\s*x\s+(?:faster|slower)\b"
    r"|\b(?:faster|slower)\s+than\b"
    r"|\b\d+(?:\.\d+)?%\s*(?:faster|slower|win)\b"
    r"|\b\d[\d,._]*\s*(?:ns|us|ms|MB/s|kB/s)\b[^.]{0,40}?\bon (?:an?|the) (?:ESP32|S3|S2|P4|C3|C6|die|chip)",
    re.I,
)

# History: a sentence about code that is not there to read.
HISTORY = re.compile(
    r"\b(?:used to (?:be|live|hang|call|do)|it used to|that used to|which used to)\b"
    r"|\bwas previously\b|\bformerly\b|\bthe old (?:code|note|path|way|one)\b"
    r"|\boriginally\b|\bno longer\b|\bthis replaced\b|\bit replaces\b"
    r"|\bused to be inferred\b|\bthe loop that used to\b",
    re.I,
)

# Tradeoff: a comparison against a road not taken.
TRADEOFF = re.compile(
    r"\b(?:simpler|easier|cheaper|cleaner|more efficient|less efficient)\s+than\b"
    r"|\bat the cost of\b|\bnot a (?:style )?preference\b|\bnot worth shipping\b"
    r"|\bwasteful\b",
    re.I,
)

# Meta-commentary that speaks to a reader, and does not tell what the code does.
META = re.compile(
    r"\b(?:see the handover|for now|read before applying|note to|beware|"
    r"the whole reason|which is why we|the real question)\b",
    re.I,
)

RULES = (("measurement", MEASURED), ("history", HISTORY), ("tradeoff", TRADEOFF), ("meta", META))

# Lines a comment scan must not judge.
EXEMPT_LINE = re.compile(
    r"SPDX-License-Identifier|Copyright \(C\)|@file\b|@brief\b|@param\b|@return\b|"
    r"@author\b|@date\b|PROTOCORE_ALLOW_[A-Z_]+|NOSONAR|@ref\b|@p\b",
)

# The trees that a comment of src/ can name a file of.
NAMED_TREES = ("src", "deps", "include", "test", "examples", "tools", "cmake", "docs")

# The files of a vendor that a comment of src/ names. No tree here has them.
VENDOR_FILES = frozenset(("i2c_master.h", "sdkconfig.h", "windows.h"))

# A file name in a comment. A name in angle brackets is a system header, and the pattern does not take it.
FILE_NAME = re.compile(r"(?<![\w./<\-])(?:[\w\-]+/)*([A-Za-z_][\w\-]*\.(?:c|h|cpp|hpp|ino|py))\b(?![\w(])")


def comment_spans(text):
    """(line number, comment text) for every comment, with strings masked out.

    A `//` inside a string literal is not a comment. The scan skips each string first.
    Thus it does not read a URL or a format string as a comment.
    """
    out = []
    i, n = 0, len(text)
    line = 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in "\"'":
            q = c
            i += 1
            while i < n and text[i] != q:
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line += 1
                i += 1
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append((line, text[i:j]))
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i)
            j = n if j < 0 else j + 2
            out.append((line, text[i:j]))
            line += text.count("\n", i, j)
            i = j
        else:
            i += 1
    return out


def is_file_header(text, start_line):
    """True for a leading /** ... */ block with @file. It documents the file, and it is not a code comment."""
    return start_line <= 40 and "@file" in text


def tree_files():
    """The name of each file in NAMED_TREES, without its directory."""
    names = set(VENDOR_FILES)
    for top in NAMED_TREES:
        for _, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = [x for x in dirs if x not in (".git", ".pio", "node_modules")]
            names.update(files)
    return names


def findings():
    out = []
    files = tree_files()
    for d, dirs, fs in os.walk(SRC):
        dirs[:] = [x for x in dirs if x not in (".git", ".pio")]
        for f in sorted(fs):
            if not f.endswith((".c", ".h", ".cpp")):
                continue
            p = os.path.join(d, f)
            rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            for line, body in comment_spans(text):
                for at, raw in enumerate(body.split("\n")):
                    for m in FILE_NAME.finditer(raw):
                        if m.group(1) not in files:
                            out.append(("no-such-file", rel, line + at, raw.strip()[:110], m.group(1)))
                if is_file_header(body, line):
                    continue
                for raw in body.split("\n"):
                    if EXEMPT_LINE.search(raw):
                        continue
                    for kind, rx in RULES:
                        m = rx.search(raw)
                        if m:
                            out.append((kind, rel, line, raw.strip()[:110], m.group(0)))
                            break
    return out


def key_of(f):
    """Keyed without the line number. Thus unrelated edits above a site do not resurrect it."""
    return f"{f[0]}|{f[1]}|{f[3]}"


def main(argv):
    found = findings()
    if "--files" in argv:
        dead = [f for f in found if f[0] == "no-such-file"]
        for _, rel, line, _, hit in dead:
            print(f"  {rel}:{line}: no file has the name {hit}", file=sys.stderr)
        print(f"check_comments: {len(dead)} comment(s) name a file that is not in the repository")
        return 1 if dead else 0
    path = baseline.path_for(__file__, "comments_baseline")

    if "--save" in argv:
        n = baseline.save(path, (key_of(f) for f in found))
        print(f"check_comments: recorded {n} known site(s)")
        return 0

    new, known, fixed = baseline.filter_new(found, key_of, path)
    if new:
        print(f"check_comments: {len(new)} new story comment(s):", file=sys.stderr)
        for kind, rel, line, raw, hit in new[:40]:
            print(f"  {rel}:{line}: [{kind}] {raw}", file=sys.stderr)
        if len(new) > 40:
            print(f"  ... {len(new) - 40} more", file=sys.stderr)
        print(
            "\nA comment states what the code below it does. Not a measurement, not what the\n"
            "code used to be, not why one shape was chosen over another. A file that it names is in\n"
            "the repository. See docs/SRCBANNED.md.",
            file=sys.stderr,
        )
        return 1

    print(f"check_comments: OK - no new violations ({known} known remain, {fixed} fixed)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
