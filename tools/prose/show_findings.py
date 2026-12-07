"""Prints each prose finding with the whole line that holds it, for a rewrite.

A fix of a finding needs the sentence, and not only the token. The gate prints a file, a line and a
phrase. That shows the site, but a rewrite from the phrase alone can say less than the original.

docs-check: quoting
    python tools/prose/show_findings.py src hooks          # checked types
    python tools/prose/show_findings.py --unread src       # types the gate does not read
    python tools/prose/show_findings.py --tsv src          # tab separated, for a fix table
docs-check: end quoting

The script prints one line for each finding. A source line with two findings shows two times. Thus
one pass rewrites both, and the second does not stay in place.
"""

import io
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(HERE, "tools", "prose", "docs_check")
UNREAD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "grade_unread.py")

# A finding line, and the first ":<line>:" after at least one octet of path inside it.
SITE = re.compile(r"^\s*(?:prose|BREAK)\s(.*)$")
LINE_MARK = re.compile(r":(\d+):\s*")


def main():
    argv = [one for one in sys.argv[1:] if not one.startswith("-")]
    unread = "--unread" in sys.argv
    as_tsv = "--tsv" in sys.argv
    targets = argv or ["src"]

    if unread:
        call = [sys.executable, UNREAD] + targets
    else:
        call = [sys.executable, CHECK] + targets
    done = subprocess.run(
        call, capture_output=True, text=True, encoding="utf-8", env=dict(os.environ, PYTHONIOENCODING="utf-8")
    )

    held = {}
    displayed = 0
    for line in (done.stdout + done.stderr).split("\n"):
        site = SITE.match(line)
        rest = site.group(1).lstrip() if site else ""
        mark = LINE_MARK.search(rest, 1) if site else None
        found = (rest[: mark.start()], mark.group(1), rest[mark.end() :]) if mark else None
        if not found:
            continue
        name, number, what = found[0], int(found[1]), found[2]
        path = name if os.path.isabs(name) else os.path.join(HERE, name)
        if path not in held:
            try:
                with io.open(path, encoding="utf-8", errors="replace") as handle:
                    held[path] = handle.read().split("\n")
            except OSError:
                held[path] = []
        lines = held[path]
        text = lines[number - 1] if 0 < number <= len(lines) else "<line not found>"
        token = what.split("'")[1] if "'" in what else what
        if as_tsv:
            print("%s\t%d\t%s\t%s" % (name, number, token, text))
        else:
            print("%s:%d  [%s]" % (name, number, token))
            print("    %s" % text.rstrip())
        displayed += 1

    if not as_tsv:
        print("")
        print("%d finding(s) with their lines" % displayed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
