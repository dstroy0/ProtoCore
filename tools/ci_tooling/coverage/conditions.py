#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The table of the condition coverage (MC/DC) of each file, from the union of the tracefiles.

Each condition of a decision has two outcomes. An outcome counts where a run shows that it alone sets the decision. GCC
measures this from version 14 (-fcondition-coverage). The SonarQube format has no place for it. Thus this writes a table
of its own, test/conditions.tsv: the outcomes of each file, and the ones that no test shows.
"""

import json
import os

HEAD = "file\toutcomes\tnot shown"


def counts(trace):
    """The outcomes of each file of a merged tracefile, and how many of them no test shows."""
    out = {}
    for one in trace["files"]:
        seen = [condition for line in one["lines"] for condition in line.get("conditions", [])]
        if seen:
            total = sum(condition["count"] for condition in seen)
            out[one["file"]] = (total, total - sum(condition["covered"] for condition in seen))
    return out


def write(merged, path):
    """Write the table of the tracefile @p merged to @p path."""
    with open(merged, encoding="utf-8") as fh:
        found = counts(json.load(fh))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(HEAD + "\n" + "".join("%s\t%d\t%d\n" % ((name,) + found[name]) for name in sorted(found)))


def read(path):
    """The outcomes that no test shows, for each file of the table. No table is no row."""
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        rows = [row.split("\t") for row in fh.read().splitlines()[1:]]
    return {name: int(left) for name, _, left in rows}
