#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The traceability matrix of ProtoCore: each clause of an RFC to its code and its test, and each test to its clause.

The tools are those of idemIP, in include/idemIP/tools/dev_env, and this file sets them for this tree. The rules
of a clause and of a link are in docs/TRACEABILITY.md. The decisions are in tools/ci_tooling/trace/register.txt.

  - The code is src/, without src/ports/arduino, which holds only forwards to other files.
  - The evidence is each test case of test/unit and test/env.
  - The documents are those that src/ names. The texts are in docs/learn/rfc/text and in the documents of idemIP.

idemIP has a matrix of its own. A document that idemIP obeys for this library stands under [document] in the register.

```
    python -m tools.ci_tooling.trace.matrix                      the totals of each document
    python -m tools.ci_tooling.trace.matrix --check              the gate
    python -m tools.ci_tooling.trace.matrix --prove              put each fault into the tree, and name each one
    python -m tools.ci_tooling.trace.matrix --open 6455          the open clauses of one document, with their text
    python -m tools.ci_tooling.trace.matrix --write              write the lists of the register again
    python -m tools.ci_tooling.trace.matrix --review src/a.c:f   accept one function that changed alone
    python -m tools.ci_tooling.trace.matrix --csv build/matrix.csv
```
"""

import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
IDEMIP = os.path.join(ROOT, "include", "idemIP")
sys.path.insert(0, os.path.join(IDEMIP, "tools", "dev_env"))

try:
    import rfc
    import tracedoc
    import tracematrix
except ImportError as absent:
    raise SystemExit("trace: include/idemIP is empty. Run: git submodule update --init") from absent

REGISTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "register.txt")
RFC_TEXTS = (("docs", "learn", "rfc", "text"), ("include", "idemIP", "docs", "learn", "RFC"))
NIST_TEXTS = ("include", "idemIP", "docs", "learn", "NIST")
SOURCES = ("src", "test/unit", "test/env")
FORWARDS = "src/ports/arduino"
RFC_NAME = re.compile(r"^rfc0*(\d+)\.txt$")

# The headings that section_names of idemIP does not read, each one as its document prints it. A heading stands here
# only while that reader does not find it. The gate reports an entry that has no more use.
HEADINGS = {
    "959": {"3.4": "TRANSMISSION MODES", "4.1.2": "TRANSFER PARAMETER COMMANDS", "4.2": "FTP REPLIES"},
    "7822": {"7.5": "NTP Extension Field Format"},
    "SP800-208": {"5": "eXtended Merkle Signature Scheme (XMSS) Parameter Sets"},
}

_names_of = tracedoc.section_names


def slashed(path, root):
    """The path from @p root, with a slash on each system."""
    return os.path.relpath(path, root).replace(os.sep, "/")


def read_tree(root=None):
    """(path, text) of each source and of each test of the tree."""
    root = root or ROOT
    out = []
    for part in SOURCES:
        for base, below, names in os.walk(os.path.join(root, *part.split("/"))):
            if slashed(base, root) == FORWARDS:
                below[:] = []
                continue
            below.sort()
            for name in sorted(names):
                if name.endswith((".c", ".h")) and name != "unity_runner.c":
                    path = os.path.join(base, name)
                    out.append((slashed(path, root), rfc.read(path)))
    return out


def read_texts(root=None):
    """Each document that the tree has, by its number. The first folder that has an RFC gives its text."""
    root = root or ROOT
    out = {}
    for folder in RFC_TEXTS:
        place = os.path.join(root, *folder)
        for name in sorted(os.listdir(place)) if os.path.isdir(place) else ():
            found = RFC_NAME.match(name)
            if found and found.group(1) not in out:
                out[found.group(1)] = rfc.read(os.path.join(place, name))
    place = os.path.join(root, *NIST_TEXTS)
    for name in sorted(os.listdir(place)) if os.path.isdir(place) else ():
        if name.endswith(".txt"):
            out[name[:-4].upper()] = rfc.read(os.path.join(place, name))
    return out


def named_by_code(files):
    """Each document that a source of src/ names."""
    out = set()
    for path, text in files:
        if path.startswith("src/"):
            out |= {number for _, number in rfc.named(rfc.normalize(text))}
    return out


def read_corpus(root=None):
    """The documents that the code names, each one with its text."""
    wanted = named_by_code(read_tree(root))
    return {number: text for number, text in read_texts(root).items() if number in wanted}


def has_heading(text, number, title):
    """Whether a line of @p text is the heading, with its number and its title."""
    return re.search(r"^ *%s\.? +%s\s*$" % (re.escape(number), re.escape(title)), text, re.M) is not None


def section_names(text):
    """The sections of a document, with the headings of HEADINGS that its text has."""
    names = _names_of(text)
    for headings in HEADINGS.values():
        if all(has_heading(text, number, title) for number, title in headings.items()):
            names = names | set(headings)
    return names


def heading_problems(texts):
    """An entry of HEADINGS that its document does not have, or that the reader of idemIP finds alone."""
    out = []
    for document, headings in HEADINGS.items():
        if document not in texts:
            out.append("HEADINGS has %s, and the code does not name that document" % document)
            continue
        names = _names_of(texts[document])
        for number, title in headings.items():
            if not has_heading(texts[document], number, title):
                out.append("HEADINGS: %s has no heading %s %s" % (document, number, title))
            elif number in names:
                out.append("HEADINGS: the reader finds %s sec %s, and the entry must go" % (document, number))
    return out


def text_problems(files, texts, reasons):
    """A document that the code names, with no text in the tree and no reason under [document]."""
    absent = named_by_code(files) - set(texts) - set(reasons)
    return ["%s has no text in the tree, and [document] has no reason" % tracedoc.prefix(n) for n in sorted(absent)]


def set_for_this_tree():
    """Gives the tools of idemIP the places of this tree."""
    rfc.ROOT = ROOT
    tracematrix.ROOT = ROOT
    tracematrix.REGISTER = REGISTER
    tracematrix.read_tree = read_tree
    tracematrix.read_corpus = read_corpus
    tracematrix.section_names = section_names


def main():
    set_for_this_tree()
    code = tracematrix.main()
    if "--check" not in sys.argv[1:]:
        return code
    register = tracematrix.read_register(rfc.read(REGISTER))
    problems = heading_problems(read_corpus()) + text_problems(read_tree(), read_texts(), register.reasons["document"])
    for line in problems:
        print(line)
    return 1 if problems else code


if __name__ == "__main__":
    sys.exit(main())
