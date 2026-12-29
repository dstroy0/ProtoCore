#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The coverage gate: no file of src/ loses coverage, and a new file starts with all of it.

The record coverage_record.tsv has one row for each file with a line, a branch or a condition that no test shows. The
counts of a row are the most that the gate accepts. A file with no row needs all three. A row with the word "none" is a
source file that no host build measures. The word "first" stands for a count that the next measurement sets. The gate
also refuses each mark that hides code from the measurement.

A condition has two outcomes. Each of them needs a run where it alone sets the decision (MC/DC). The table of the
conditions comes from conditions.py.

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

from tools.ci_tooling.coverage import conditions
from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
REPORT = os.path.join(ROOT, "test", "coverage.xml")
CONDITIONS = os.path.join(ROOT, "test", "conditions.tsv")
RECORD = os.path.join(ROOT, "tools", "ci_tooling", "coverage", "coverage_record.tsv")
KINDS = ("lines", "branches", "conditions")
HEAD = "\t".join(("file",) + KINDS)
MARK = re.compile(r"[GL]COVR?_EXCL")

# The count of a file that no host build measures.
NONE = "none"

# A count that the next measurement sets.
FIRST = "first"

# The files that gen_arduino_shims.py writes.
SHIMS = "src/ports/arduino/"

# The counts of a file with no row.
NOTHING = (0,) * len(KINDS)


def measured(report, shown):
    """The lines, the branches and the outcomes of conditions that no test takes, for each file of a report."""
    out = {}
    left = conditions.read(shown)
    for one in ET.parse(report).getroot().findall("file"):
        lines = sum(line.get("covered") != "true" for line in one)
        branches = sum(int(line.get("branchesToCover", 0)) - int(line.get("coveredBranches", 0)) for line in one)
        out[one.get("path")] = (lines, branches, left.get(one.get("path"), 0))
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


def state(report, shown, texts):
    """The counts of each file of src/: of the report, or NONE for a .c file that the report does not have.

    A file of SHIMS has only the include of a source of a dependency. Thus it has no row.
    """
    counts = {path: count for path, count in measured(report, shown).items() if path in texts}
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
        name, *counts = row.split("\t")
        if name in out or len(counts) != len(KINDS):
            sys.exit("%s has two rows for %s, or a row with a count missing" % (path, name))
        out[name] = NONE if counts[0] == NONE else tuple(one if one == FIRST else int(one) for one in counts)
    return out


def write_record(path, rows):
    """Write each row that accepts something."""
    out = [HEAD]
    for name in sorted(rows):
        if rows[name] == NONE:
            out.append("\t".join([name] + [NONE] * len(KINDS)))
        elif any(rows[name]):
            out.append("\t".join([name] + [str(one) for one in rows[name]]))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")


def losses(counts, record):
    """One text for each file with less coverage than the record accepts."""
    out = []
    for name in sorted(counts):
        now, most = counts[name], record.get(name, NOTHING)
        if most == NONE or now == most:
            continue
        if now == NONE:
            out.append("%s: no host build measures it" % name)
            continue
        for at, kind in enumerate(KINDS):
            if most[at] != FIRST and now[at] > most[at]:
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
        most = record.get(name, NOTHING)
        if most == NONE:
            out[name] = now
        elif now == NONE:
            out[name] = most
        else:
            out[name] = tuple(new if old == FIRST else min(new, old) for new, old in zip(now, most))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", default=REPORT)
    ap.add_argument("--conditions", default=CONDITIONS)
    ap.add_argument("--record", default=RECORD)
    ap.add_argument("--root", default=ROOT, help="the tree with src/")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--check", action="store_true")
    what.add_argument("--lower", action="store_true")
    a = ap.parse_args(argv)
    if not conditions.read(a.conditions):
        sys.exit("%s has no row: GCC measures the conditions from version 14" % a.conditions)
    texts = sources(a.root)
    counts, record = state(a.report, a.conditions, texts), read_record(a.record)
    if a.lower:
        write_record(a.record, lowered(counts, record))
        return 0
    bad = losses(counts, record) + marks(texts)
    for one in bad:
        print(one)
    seen = [count for count in counts.values() if count != NONE]
    totals = ", ".join("%d %s" % (sum(count[at] for count in seen), kind) for at, kind in enumerate(KINDS))
    print("%d files measured, %d not measured" % (len(seen), len(counts) - len(seen)))
    print("with no test: %s; %d failures" % (totals, len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
