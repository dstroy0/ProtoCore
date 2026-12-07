"""Applies prose rewrites from a table, one exact site at a time, and refuses a bad row.

A rewrite that matches nothing leaves the finding in place while the run looks good. A rewrite that
matches two times edits a site that no person read. This script refuses both.

docs-check: quoting
    python tools/prose/fix_prose.py                    # report what would change
    python tools/prose/fix_prose.py --write            # change it
    python tools/prose/fix_prose.py --table other.tsv  # a different table
docs-check: end quoting

Each row of the table has three fields with a tab between them. They are a file, the exact text to
find, and the text that replaces it. \\n stands for a line break inside a field. The text must occur one time in that file.
Zero times means that the source moved and the row is stale. Two times means that the row does not
identify one site.

WHY THE TABLE IS A SEPARATE FILE

A rewrite table must quote the banned text that it replaces. In a Python file, the gate flags those
phrases. The table is data in prose_fixes.tsv, which the gate does not read. Thus the gate can hold
this module to its own standard.

A row that the tree already shows reports as `already`, and it is not an error. Thus a second run of
a table needs no change to the table.

A replacement can itself be a finding. Thus the script asks the gate about each replacement before
it writes it. It does not keep a second copy of the list of the gate.
"""

import io
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(HERE, "tools", "prose", "docs_check")
TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "prose_fixes.tsv")
ROOM = os.path.join(HERE, "build", "fix_prose")


def clean(text):
    """(True, "") where the gate finds nothing in this replacement, else (False, the first finding).

    The script asks the gate. A copy of the banned list here can drift from the list of the gate, and
    the drift goes in the direction of a pass.
    """
    shutil.rmtree(ROOM, ignore_errors=True)
    os.makedirs(ROOM)
    probe = os.path.join(ROOM, "candidate.md")
    with io.open(probe, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    done = subprocess.run(
        [sys.executable, CHECK, probe],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=dict(os.environ, PYTHONIOENCODING="utf-8"),
    )
    hits = [one.strip() for one in (done.stdout + done.stderr).split("\n") if "candidate.md:" in one]
    if not hits:
        return True, ""
    said = hits[0]
    return False, said[said.find("candidate.md:") + len("candidate.md:") :].strip()


def endings(path):
    """The line ending that the file uses. The write keeps it, and thus does not change each line.

    A read with universal newlines gives each line a \\n. A write with newline="\\n" then changes each
    line of a CRLF file. That gives a diff of the whole file for a change of two words.
    """
    with io.open(path, "rb") as handle:
        raw = handle.read()
    if b"\r\n" in raw:
        return "\r\n"
    if b"\r" in raw:
        return "\r"
    return "\n"


def rows(path):
    """The table without its blank lines and comments, and with each \\n as a line break."""
    out = []
    with io.open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3:
                sys.stderr.write(
                    "%s line %d: wants three tab separated fields, has %d\n"
                    % (os.path.basename(path), number, len(parts))
                )
                raise SystemExit(1)
            out.append(tuple(one.replace("\\n", "\n") for one in parts))
    return out


def main():
    write = "--write" in sys.argv
    table = TABLE
    if "--table" in sys.argv:
        table = sys.argv[sys.argv.index("--table") + 1]
    if not os.path.exists(table):
        sys.stderr.write("no table at %s\n" % table)
        return 1

    bad = 0
    done = 0
    already = 0

    for name, was, now in rows(table):
        path = os.path.join(HERE, name.replace("/", os.sep))
        if not os.path.exists(path):
            print("  MISSING  %s" % name)
            bad += 1
            continue
        with io.open(path, encoding="utf-8") as handle:
            text = handle.read()

        seen = text.count(was)
        if seen == 0:
            if text.count(now):
                already += 1
                continue
            print("  STALE    %s: no match for %r" % (name, was.split("\n")[0][:52]))
            bad += 1
            continue
        if seen > 1:
            print("  AMBIGUOUS %s: %d matches for %r" % (name, seen, was.split("\n")[0][:44]))
            bad += 1
            continue

        good, why = clean(now)
        if not good:
            print("  ERROR  %s: the replacement is itself a finding, %s" % (name, why))
            bad += 1
            continue

        if write:
            with io.open(path, "w", encoding="utf-8", newline=endings(path)) as handle:
                handle.write(text.replace(was, now))
        print("  %-9s %s" % ("fixed" if write else "would fix", name))
        done += 1

    print("")
    print("%d %s, %d already applied, %d errored" % (done, "applied" if write else "to apply", already, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
