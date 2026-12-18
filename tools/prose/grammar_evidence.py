#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Count each grammar pattern per 100k words of the reference papers, and of each text named after them.
#
#   Usage:  python tools/prose/grammar_evidence.py [TEXT ...]
#
# The column of the papers, for ISMS, is GRAMMAR_RATE in docs_check/grammar.py, in the form that the
# file uses. Each TEXT gets a column of its own, for example the plain text of a tree from
# docs_check --plain.
#
# The script reads each text as the checker reads a file. It joins lines into runs at blank lines,
# and it compiles each pattern with IGNORECASE. A count by another method counts a different pattern.
#
# The script reads the papers whole, with their glosses and orthography, and with no gate.
# GRAMMAR_CORPUS states this at each place that prints a rate.

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from docs_check import CONFIRM, GRAMMAR, ISMS, runs  # noqa: E402

PAPERS = os.path.join(HERE, "..", "..", "build", "papers")


def lines_of(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def papers_lines():
    """Every line of every paper's text under build/papers, a blank line between two papers."""
    held = []
    for name in sorted(os.listdir(PAPERS)):
        if name.endswith(".txt"):
            held.extend(lines_of(os.path.join(PAPERS, name)))
            held.append("")
    return held


def rates(lines):
    """Each pattern's count per 100k words of the lines, and the word count."""
    texts = [text for text, _ in runs(lines)]
    words = max(1, sum(len(text.split()) for text in texts))
    compiled = [(pattern, re.compile(pattern, re.IGNORECASE)) for pattern in GRAMMAR]
    found = {}
    for pattern, rule in compiled:
        held = CONFIRM.get(pattern, lambda hit: True)
        count = sum(1 for text in texts for hit in rule.finditer(text) if held(hit))
        found[pattern] = count * 100000.0 / words
    return found, words


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not os.path.isdir(PAPERS):
        print("  no papers at %s" % os.path.normpath(PAPERS))
        return 4
    human, total = rates(papers_lines())
    beside = [(path, rates(lines_of(path))) for path in sys.argv[1:]]
    print("# %d words of papers" % total)
    for path, (_, words) in beside:
        print("# %d words of %s" % (words, path))
    print("GRAMMAR_RATE = dict(zip(ISMS, (%s)))" % ", ".join("%.2f" % human[pattern] for pattern in ISMS))
    if beside:
        print()
        print("%9s %s  pattern" % ("papers", " ".join("%9s" % ("text %d" % (at + 1)) for at in range(len(beside)))))
        for pattern in GRAMMAR:
            print(
                "%9.2f %s  %s"
                % (
                    human[pattern],
                    " ".join("%9.2f" % found[pattern] for _, (found, _) in beside),
                    pattern[:90],
                )
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
