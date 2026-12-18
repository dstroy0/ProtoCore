#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Validate test/coverage.xml against the SonarQube generic test coverage format.

The SonarQube documentation gives the format at
https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/test-coverage/generic-test-data.md
and on the sonarqube-cloud page of the same name, retrieved 2026-08-14:

```
root      <coverage version="1">
file      mandatory  path            xs:string, absolute or relative to the module root
line      mandatory  lineNumber      xs:positiveInteger
          mandatory  covered         xs:boolean
          optional   branchesToCover xs:nonNegativeInteger
          optional   coveredBranches xs:nonNegativeInteger
```

Checks 1-6 come from that specification. Checks 7-10 are invariants of this project. The
specification says nothing on duplicate lines, on branch arithmetic, or on paths that do not
resolve. A report can satisfy the schema and still describe a tree that does not exist.

Checks:
  1. The root element is `coverage` and carries version="1".
  2. Each element under the root is `file`, and each element under a file is `lineToCover`.
  3. Each file carries a non-empty `path`.
  4. Each lineToCover carries lineNumber and covered.
  5. The lineNumber is a positive integer. A branchesToCover or coveredBranches value is a
     non-negative integer.
  6. The covered value is an xs:boolean value: true, false, 1 or 0.
  7. No lineNumber occurs twice within one file. With --merge-mode-functions=separate, gcovr gives
     the inline lines of a header once for each translation unit that includes it. The
     dedupe_sonar_cov pass folds them. A duplicate here shows that this pass did not run.
  8. The coveredBranches value is at most the branchesToCover value.
  9. Each `path` resolves to a file in the tree that the report measured.
 10. No lineNumber exceeds the line count of its file. A line past the end shows a report from
     before an edit that moved its lines.

The tree that the report measured is the tree of the last commit that wrote the report. A push of
a source edit lands before the full-matrix run writes a new report. Thus the report and HEAD can
differ, and checks 9 and 10 read each file from that commit. A report with changes that git does
not hold yet comes from a new run, and then the checks read the working tree.

The exit status is 0 for a clean report, and 1 for a report with a violation. With no report, the
exit status is 0. Only a full-matrix run writes coverage, and a checkout can have no report.
"""

import argparse
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
DEFAULT = os.path.join("test", "coverage.xml")

BOOLS = ("true", "false", "1", "0")


def _int(value, allow_zero):
    """Parse an xs:(positive|nonNegative)Integer, or None when it is neither."""
    if value is None or not value.lstrip("+").isdigit():
        return None
    n = int(value)
    if n < 0 or (n == 0 and not allow_zero):
        return None
    return n


def text_lines(data):
    """Lines of text in the bytes. A trailing newline ends the last line and does not start a new
    one. A count of one more makes the check one line too lenient. An edit that removes one line
    then goes through."""
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def line_count(path):
    """Lines of text in the file."""
    with open(path, "rb") as fh:
        return text_lines(fh.read())


def git_output(root, *args, feed=None):
    """The output of a git command in root, or None when git fails or is absent."""
    try:
        done = subprocess.run(["git", "-C", root, *args], input=feed, capture_output=True)
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


def measured_commit(report, root):
    """The last commit that wrote the report. None stands for the working tree: the report has
    changes that git does not hold, or no commit wrote it, or git is absent."""
    rel = os.path.relpath(report, root).replace("\\", "/")
    if git_output(root, "diff", "--quiet", "HEAD", "--", rel) is None:
        return None
    found = git_output(root, "log", "-1", "--format=%H", "--", rel)
    if not found or not found.strip():
        return None
    return found.decode("ascii").strip()


def commit_line_counts(commit, paths, root):
    """The line count of each path in the tree of the commit. A path with no file there maps to
    None. One git cat-file call reads every file."""
    feed = "".join("%s:%s\n" % (commit, path) for path in paths).encode("utf-8")
    out = git_output(root, "cat-file", "--batch", feed=feed)
    if out is None:
        sys.exit("git cat-file failed on commit %s" % commit)
    counts = {}
    pos = 0
    for path in paths:
        eol = out.index(b"\n", pos)
        head = out[pos:eol].split()
        pos = eol + 1
        if head[-1] in (b"missing", b"ambiguous"):
            counts[path] = None
            continue
        size = int(head[2])
        counts[path] = text_lines(out[pos : pos + size]) if head[1] == b"blob" else None
        pos += size + 1
    return counts


def line_counts(report, paths, root):
    """The line count of each path in the tree that the report measured, or None where that tree
    has no file at the path."""
    commit = measured_commit(report, root)
    if commit is not None:
        return commit_line_counts(commit, paths, root)
    counts = {}
    for path in paths:
        full = os.path.join(root, *path.split("/"))
        counts[path] = line_count(full) if os.path.isfile(full) else None
    return counts


def check(report, root=ROOT):
    """Every violation in the report, as a list of strings."""
    bad = []
    try:
        top = ET.parse(report).getroot()
    except ET.ParseError as e:
        return ["not well-formed XML: %s" % e]

    if top.tag != "coverage":
        bad.append("root element is <%s>, must be <coverage>" % top.tag)
    if top.get("version") != "1":
        bad.append('root must carry version="1", found %r' % top.get("version"))

    paths = sorted({fe.get("path") for fe in top if fe.tag == "file" and fe.get("path")})
    counts = line_counts(report, paths, root)

    for fe in top:
        if fe.tag != "file":
            bad.append("<%s> under the root, only <file> is allowed" % fe.tag)
            continue
        path = fe.get("path")
        if not path:
            bad.append("<file> without a path attribute")
            continue

        nlines = counts[path]
        if nlines is None:
            bad.append("%s: path does not resolve to a file in the tree that the report measured" % path)

        seen = set()
        for le in fe:
            if le.tag != "lineToCover":
                bad.append("%s: <%s> under <file>, only <lineToCover> is allowed" % (path, le.tag))
                continue

            raw = le.get("lineNumber")
            num = _int(raw, allow_zero=False)
            if num is None:
                bad.append("%s: lineNumber %r is not a positive integer" % (path, raw))
                continue
            if num in seen:
                bad.append("%s: line %d is described more than once" % (path, num))
            seen.add(num)

            cov = le.get("covered")
            if cov is None:
                bad.append("%s:%d: covered is mandatory" % (path, num))
            elif cov not in BOOLS:
                bad.append("%s:%d: covered=%r is not a boolean" % (path, num, cov))

            btc = le.get("branchesToCover")
            cb = le.get("coveredBranches")
            nb = _int(btc, allow_zero=True) if btc is not None else None
            nc = _int(cb, allow_zero=True) if cb is not None else None
            if btc is not None and nb is None:
                bad.append("%s:%d: branchesToCover=%r is not a non-negative integer" % (path, num, btc))
            if cb is not None and nc is None:
                bad.append("%s:%d: coveredBranches=%r is not a non-negative integer" % (path, num, cb))
            if nb is not None and nc is not None and nc > nb:
                bad.append("%s:%d: coveredBranches %d exceeds branchesToCover %d" % (path, num, nc, nb))

            if nlines is not None and num > nlines:
                bad.append("%s: line %d cited, the file has %d - the report predates an edit" % (path, num, nlines))
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", nargs="?", default=DEFAULT, help="coverage report (default %s)" % DEFAULT)
    ap.add_argument("-q", "--quiet", action="store_true", help="print nothing when the report is clean")
    a = ap.parse_args()

    report = a.report if os.path.isabs(a.report) else os.path.join(ROOT, a.report)
    if not os.path.isfile(report):
        if not a.quiet:
            print("no coverage report at %s - nothing to check" % a.report)
        return 0

    bad = check(report)
    if bad:
        rel = os.path.relpath(report, ROOT).replace("\\", "/")
        print("%s: %d violation(s) of the SonarQube generic coverage format" % (rel, len(bad)), file=sys.stderr)
        for b in bad[:40]:
            print("  " + b, file=sys.stderr)
        if len(bad) > 40:
            print("  ... and %d more" % (len(bad) - 40), file=sys.stderr)
        return 1
    if not a.quiet:
        print("%s is a valid generic coverage report." % a.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
