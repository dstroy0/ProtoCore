#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Give each branch of a gcovr tracefile an identity that is the same in each program.

gcovr knows a branch by its position in its line and by two block numbers of the compiler. The block numbers count
through the whole function. Thus one more statement above a line, under the flags of one env, gives each branch below it
new numbers. A union of two envs then has the branch two times, and one of them has no run.

This gives each branch its position alone, and the number of the branches of its line. A line that two envs compile to
a different number of branches keeps both forms. A header that many files of one env include has one form of each branch.

gcovr takes a position from the text of gcov, and none from its JSON, which GCC 14 and later give. Thus a branch with no
position gets the place that it has in the list. Without it, the two sides of a decision have one identity.

docs-check: quoting
    python -m tools.ci_tooling.coverage.branch_ids coverage_reports/native_mnt.json
docs-check: end quoting
"""

import json
import sys


def of_line(branches):
    """The branches of one line, one for each position, with the counts of that position added."""
    found = {}
    for at, branch in enumerate(branches):
        place = branch.get("branchno", at)
        if place in found:
            found[place]["count"] += branch["count"]
        else:
            found[place] = {name: value for name, value in branch.items() if not name.endswith("_block_id")}
            found[place]["branchno"] = place
    for branch in found.values():
        branch["source_block_id"] = len(found)
    return [found[place] for place in sorted(found)]


def stable(path):
    """Write the tracefile at @p path again, with the stable identity of each branch."""
    with open(path, encoding="utf-8") as fh:
        trace = json.load(fh)
    for one in trace["files"]:
        for line in one["lines"]:
            line["branches"] = of_line(line["branches"])
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(trace, fh)


def main(argv):
    if not argv:
        print("usage: branch_ids.py <tracefile>...", file=sys.stderr)
        return 2
    for path in argv:
        stable(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
