"""Grades the repair table, prose_fixes.tsv. No other check reads it.

`prose_fixes.tsv` is a table of find and replace rows for source files. This script looks for two
faults in it, and no other check sees either fault.

FAULT ONE: A REPLACEMENT THAT IS ITSELF BANNED

A row can replace one banned phrase with another banned phrase. When the target is a file that the
gate does not read, the run reports success. A table that writes the fault that it repairs is worse
than no table, because the run looks clean.

FAULT TWO: A REPLACEMENT THAT REMOVES A WORD AND LEAVES A HOLE

A replacement with fewer words can leave a sentence that is not grammatical. No gate sees that,
because a broken sentence contains no banned token. Two examples of the shape:

docs-check: quoting
    `is the one to take seriously`  ->  `is the to take seriously`
    "the arm whose arithmetic"      ->  "the whose arithmetic"
docs-check: end quoting

The repair of such a row is a rewrite of the sentence, which a table cannot do. A removal can also
be the correct repair. Thus this script does not ban a row with fewer words. It lists each such row,
and a person reads each sentence that results.

    python tools/prose/check_fixes.py
"""

import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TABLE = os.path.join(HERE, "prose_fixes.tsv")

sys.path.insert(0, HERE)
import docs_check  # noqa: E402


def rows_of(path):
    """Every rule as (line number, target file, find, replace). Blank and comment lines skipped."""
    out = []
    with io.open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                out.append((number, None, None, None))
                continue
            out.append((number, parts[0], parts[1], parts[2]))
    return out


def banned_in(text):
    """Every banned pattern that this text matches, from the list of the docs gate.

    The script reads `docs_check.BANNED` and keeps no copy of it. Thus the two lists cannot drift
    apart.
    """
    hits = []
    for pattern in docs_check.BANNED:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(pattern)
    return hits


def main():
    rows = rows_of(TABLE)
    broken = 0
    deletions = []

    print("=" * 78)
    print("  GRADING THE REPAIR TABLE")
    print("=" * 78)
    print()
    print("  %d rules in %s" % (len(rows), os.path.relpath(TABLE, ROOT).replace("\\", "/")))
    print()

    for number, target, find, replace in rows:
        if target is None:
            print("  BREAK line %d: not three tab-separated fields" % number)
            broken += 1
            continue

        # THE REPLACEMENT MUST BE CLEAN. The same list that refuses a phrase that a person types
        # grades the text that the row writes.
        hits = banned_in(replace)
        if hits:
            print("  BREAK line %d: the REPLACEMENT is itself banned" % number)
            print("      file     %s" % target)
            print("      find     %r" % find)
            print("      replace  %r" % replace)
            for pattern in hits:
                print("      matches  %s" % pattern)
            broken += 1
            continue

        # A row that keeps its count of words cannot leave a hole. The list holds only the rows with fewer words.
        if len(replace.split()) < len(find.split()):
            deletions.append((number, target, find, replace))

    print()
    print("-" * 78)
    print()
    print("  %d rule(s) drop at least one word. Each one can leave a sentence ungrammatical," % len(deletions))
    print("  and no gate in this tree can see that, and each has to be read by a human:")
    print()
    for number, target, find, replace in deletions[:40]:
        short_find = find if len(find) <= 40 else find[:37] + "..."
        short_replace = replace if len(replace) <= 40 else replace[:37] + "..."
        print("    %3d  %-42r -> %r" % (number, short_find, short_replace))
    if len(deletions) > 40:
        print("    ... and %d more" % (len(deletions) - 40))

    print()
    print("=" * 78)
    if broken:
        print("  %d rule(s) would write a banned phrase. Fix them before running the table." % broken)
    else:
        print("  No rule writes a banned phrase.")
    print("=" * 78)
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
