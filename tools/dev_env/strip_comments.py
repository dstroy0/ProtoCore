#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Strip C comments from a file or tree, and keep the code and the license header.

Patterns over source lines drive an API conversion, and prose breaks those patterns. A rewrite at
the start of a line cannot tell a call from a sentence that names the same call. A match across
the edge of a comment puts the sentence into the code. When the comments go first, the rewrite
is mechanical.

What stays:
  - the copyright and SPDX block at the top, which states a license and does not describe code.
  - string and character literals, with their escapes. Thus the tool does not read "http://x" as a comment.
  - the line count of block comments. Thus a compiler error still points at the right line.

Usage:
    python tools/dev_env/strip_comments.py PATH [PATH ...]
    python tools/dev_env/strip_comments.py PATH --go

The first form is a dry run, and it only reports. The second form rewrites each file in place.
The option --ext .c,.h gives the suffixes to visit, and .c,.h is the default. The option
--no-header also strips the copyright and SPDX block at the top. The option --exclude PAT skips
each path that holds PAT, and it can repeat.

The tool rewrites a file only when the result differs. Thus a second run changes nothing.
"""

import argparse
import os
import sys


def strip(text):
    """Remove // and /* */ comments. Literals stay, and block comments leave their newlines."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            q = c
            out.append(c)
            i += 1
            while i < n:
                if text[i] == "\\":  # an escape can hide the closing quote
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                out.append(text[i])
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def header_of(text):
    """The copyright and SPDX lines at the top of the file, when the file opens with them.

    The header can be `//` lines, `#` lines or one `/* */` block. The contract of the tool is to keep
    the license. Thus a block header stays whole, as a line header does.
    """
    lines = text.split("\n")
    head = []

    # Take the block form whole. The copyright and the SPDX identifier sit on continuation lines
    # inside one comment. A match line by line keeps the opener and drops the identifier.
    first = lines[0].strip()
    if first.startswith("/*"):
        for line in lines:
            head.append(line)
            if "*/" in line:
                break
        else:
            # An opener with no close is not a header, and this tool does not know the file. An
            # empty header here keeps the whole file.
            return []
        joined = "\n".join(head)
        return head if ("Copyright" in joined or "SPDX" in joined) else []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("//") and ("Copyright" in stripped or "SPDX" in stripped or stripped == "//"):
            head.append(line)
            continue
        if stripped.startswith("#") and ("Copyright" in stripped or "SPDX" in stripped):
            head.append(line)
            continue
        break
    return head


def rewrite(text, keep_header):
    head = header_of(text) if keep_header else []
    body = "\n".join(text.split("\n")[len(head) :]) if head else text
    body = strip(body)
    out, blank = [], 0
    for line in body.split("\n"):
        if line.strip() == "":
            blank += 1
            if blank > 1:  # collapse the runs that the removal leaves
                continue
        else:
            blank = 0
        out.append(line.rstrip())
    new = ("\n".join(head) + "\n" if head else "") + "\n".join(out).lstrip("\n")
    return new if new.endswith("\n") else new + "\n"


def walk(paths, exts, excludes):
    for p in paths:
        if os.path.isfile(p):
            yield p
            continue
        for dp, _, fns in os.walk(p):
            if any(x in dp.replace("\\", "/") for x in excludes):
                continue
            for f in sorted(fns):
                if os.path.splitext(f)[1] in exts:
                    q = os.path.join(dp, f).replace("\\", "/")
                    if not any(x in q for x in excludes):
                        yield q


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--go", action="store_true", help="rewrite in place")
    ap.add_argument("--ext", default=".c,.h")
    ap.add_argument("--no-header", dest="keep_header", action="store_false")
    ap.add_argument("--exclude", action="append", default=["__pycache__", ".pio", "unity_runner.c"])
    a = ap.parse_args(argv)

    exts = set(a.ext.split(","))
    files = changed = removed = 0
    for p in walk(a.paths, exts, a.exclude):
        files += 1
        with open(p, encoding="utf-8", errors="replace", newline="") as fh:
            t = fh.read()
        new = rewrite(t, a.keep_header)
        if new == t:
            continue
        changed += 1
        removed += t.count("\n") - new.count("\n")
        if a.go:
            with open(p, "w", encoding="utf-8", newline="") as fh:
                fh.write(new)

    if a.go:
        print("visited %d, changed %d, lines removed %d" % (files, changed, removed))
    else:
        print("visited %d, would change %d, lines removed %d" % (files, changed, removed))
        print("DRY RUN - pass --go to rewrite")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
