#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The audit of the quotations: each quotation of a document in a comment has the words of that document.

A link of the matrix comes from a quotation. Thus a quotation with other words makes a wrong link, or none. The
reader of the documents is that of idemIP. The register of the quotations that are of no document is quotes.txt.

```
    python -m tools.ci_tooling.trace.quotes                       the gate
    python -m tools.ci_tooling.trace.quotes src/services          the same for some folders or files
    python -m tools.ci_tooling.trace.quotes --write               write each quotation of no document in quotes.txt
    python -m tools.ci_tooling.trace.quotes --find "the words"    the documents that have the words
```
"""

import contextlib
import io
import os
import sys

from tools.ci_tooling.trace import matrix

rfc = matrix.rfc
REGISTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quotes.txt")


def folders():
    """The folders with the texts of the RFCs that the tree has."""
    places = [os.path.join(matrix.ROOT, *folder) for folder in matrix.RFC_TEXTS]
    return [place for place in places if os.path.isdir(place)]


def fetch_from(texts):
    """A reader that gives a text of @p texts, and an empty one for a document that the tree does not have."""
    return lambda number: texts.get(str(number).lstrip("0"), "")


def sources():
    """The files that the audit reads: the same ones as the matrix."""
    return [os.path.join(*path.split("/")) for path, _ in matrix.read_tree()]


class Asked(dict):
    """An empty register that keeps each quotation that the audit looks for in it."""

    def __init__(self):
        super().__init__()
        self.keys_asked = set()

    def __contains__(self, key):
        self.keys_asked.add(key)
        return False

    def get(self, key, default=None):
        self.keys_asked.add(key)
        return default


def without_document(paths):
    """The words of each quotation that no document in reach has, one time each."""
    asked = Asked()
    kept, rfc.exempt = rfc.exempt, lambda: asked
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rfc.cmd_audit(paths)
    finally:
        rfc.exempt = kept
    words = {}
    for path in paths:
        for _, block in rfc.comment_blocks(path):
            for quotation in rfc.QUOTED.findall(rfc.normalize(block)):
                words.setdefault(rfc.squeeze(rfc.normalize(quotation))[0], rfc.normalize(quotation))
    # A quotation can begin with a bracket, which begins a part of the register. Thus each one has its marks.
    return sorted('"%s"' % words[key] for key in asked.keys_asked)


def write(paths):
    """Writes the register again. A reader of the change sees each new entry."""
    head = [line for line in rfc.read(REGISTER).split("\n") if line.startswith("#")]
    with open(REGISTER, "w", encoding="utf-8", newline="\n") as out:
        out.write("\n".join(head + ["", "[of no document in the tree]"] + without_document(paths)) + "\n")
    return 0


def main(argv):
    matrix.set_for_this_tree()
    rfc.EXEMPT_FILE = REGISTER
    rfc.law = folders
    rfc.fetch = fetch_from(matrix.read_texts())
    os.chdir(matrix.ROOT)
    if argv == ["--write"]:
        return write(sources())
    if argv[:1] == ["--find"]:
        return rfc.cmd_find(" ".join(argv[1:]))
    return rfc.cmd_audit(argv or sources())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
