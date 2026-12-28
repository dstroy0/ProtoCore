#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The coverage gate: no file of src/ loses coverage, and a new file starts with all of it.

The record coverage_record.tsv has one row for each file with a line or a branch that no test takes. The counts of a row are
the most that the gate accepts. A file with no row needs each line and each branch. A row with the word "none" is a
source file that no host build measures. The gate also refuses each mark that hides code from the measurement.

docs-check: quoting
    python -m tools.ci_tooling.coverage.cov_gate --check   # exit 1 where a file has less coverage than its row
    python -m tools.ci_tooling.coverage.cov_gate --lower   # write each lower count, and never a higher one
docs-check: end quoting
"""

import argparse
import os
import re
import sys
import xml.etree.ElementTree as ET

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
REPORT = os.path.join(ROOT, "test", "coverage.xml")
RECORD = os.path.join(ROOT, "tools", "ci_tooling", "coverage", "coverage_record.tsv")
HEAD = "file\tlines\tbranches"
MARK = re.compile(r"[GL]COVR?_EXCL")

# The count of a file that no host build measures.
NONE = "none"

# The files that gen_arduino_shims.py writes.
SHIMS = "src/ports/arduino/"


def measured(report):
    """The lines and the branches that no test takes, for each file of a report."""
    out = {}
    for one in ET.parse(report).getroot().findall("file"):
        lines = sum(line.get("covered") != "true" for line in one)
        branches = sum(int(line.get("branchesToCover", 0)) - int(line.get("coveredBranches", 0)) for line in one)
        out[one.get("path")] = (lines, branches)
    return out


def sources(root):
    """Each .c and .h file of src/, with its text."""
    out = {}
    for folder, _, names in os.walk(os.path.join(root, "src")):
        for name in names:
            if name.endswith((".c", ".h")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    out[os.path.relpath(path, root).replace(os.sep, "/")] = fh.read()
    return out


def state(report, texts):
    """The counts of each file of src/: of the report, or NONE for a .c file that the report does not have.

    A file of SHIMS has only the include of a source of a dependency. Thus it has no row.
    """
    counts = {path: count for path, count in measured(report).items() if path in texts}
    for path in texts:
        if path.endswith(".c") and path not in counts and not path.startswith(SHIMS):
            counts[path] = NONE
    return counts


def read_record(path):
    """The rows of the record. A path has one row."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        rows = fh.read().splitlines()
    if not rows or rows[0] != HEAD:
        sys.exit("%s does not start with its head line" % path)
    for row in rows[1:]:
        name, lines, branches = row.split("\t")
        if name in out:
            sys.exit("%s has two rows for %s" % (path, name))
        out[name] = NONE if lines == NONE else (int(lines), int(branches))
    return out


def write_record(path, rows):
    """Write each row that accepts something."""
    out = [HEAD]
    for name in sorted(rows):
        if rows[name] == NONE:
            out.append("%s\t%s\t%s" % (name, NONE, NONE))
        elif rows[name] != (0, 0):
            out.append("%s\t%d\t%d" % ((name,) + rows[name]))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")


def losses(counts, record):
    """One text for each file with less coverage than the record accepts."""
    out = []
    for name in sorted(counts):
        now, most = counts[name], record.get(name, (0, 0))
        if most == NONE or now == most:
            continue
        if now == NONE:
            out.append("%s: no host build measures it" % name)
            continue
        for at, kind in enumerate(("lines", "branches")):
            if now[at] > most[at]:
                out.append("%s: %d %s with no test, and the record accepts %d" % (name, now[at], kind, most[at]))
    return out


def marks(texts):
    """One text for each mark that hides code from the measurement."""
    return [
        "%s:%d: a mark hides code from the measurement" % (name, number)
        for name in sorted(texts)
        for number, line in enumerate(texts[name].splitlines(), 1)
        if MARK.search(line)
    ]


def lowered(counts, record):
    """The record with each lower count of @p counts. A file that is gone has no row, and no count goes up."""
    out = {}
    for name, now in counts.items():
        most = record.get(name, (0, 0))
        if most == NONE:
            out[name] = now
        elif now == NONE:
            out[name] = most
        else:
            out[name] = (min(now[0], most[0]), min(now[1], most[1]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", default=REPORT)
    ap.add_argument("--record", default=RECORD)
    ap.add_argument("--root", default=ROOT, help="the tree with src/")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--check", action="store_true")
    what.add_argument("--lower", action="store_true")
    a = ap.parse_args(argv)
    texts = sources(a.root)
    counts, record = state(a.report, texts), read_record(a.record)
    if a.lower:
        write_record(a.record, lowered(counts, record))
        return 0
    bad = losses(counts, record) + marks(texts)
    for one in bad:
        print(one)
    seen = [count for count in counts.values() if count != NONE]
    print(
        "%d files measured, %d not measured, %d lines and %d branches with no test, %d failures"
        % (len(seen), len(counts) - len(seen), sum(c[0] for c in seen), sum(c[1] for c in seen), len(bad))
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
