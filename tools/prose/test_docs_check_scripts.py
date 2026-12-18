#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for the scripts beside docs_check: show_findings, grade_unread, grade_tex, fix_prose,
# build_fixes, plan_fixes, check_fixes and grammar_evidence.
#
#   Usage:  python tools/prose/test_docs_check_scripts.py
#
# Each test writes a small tree under build/ and points the script at it. A small gate under build/
# takes the place of docs_check, and its output is known to the test.

import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import build_fixes  # noqa: E402
import check_fixes  # noqa: E402
import fix_prose  # noqa: E402
import grade_tex  # noqa: E402
import grade_unread  # noqa: E402
import grammar_evidence  # noqa: E402
import plan_fixes  # noqa: E402
import show_findings  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_docs_check_scripts")

# A gate that reports one finding for each named file that holds BAD, and a line for --strict.
GATE = """import sys
found = 0
for name in sys.argv[1:]:
    if name.startswith("-"):
        continue
    with open(name, encoding="utf-8") as handle:
        if "BAD" in handle.read():
            print("  prose %s:1: tier A word 'BAD', banned" % name)
            found += 1
print("")
if "--strict" in sys.argv:
    print("strict")
sys.exit(1 if found else 0)
"""

# A script that prints each named file that exists, as it is.
ECHO = """import os
import sys
for name in sys.argv[1:]:
    if os.path.isfile(name):
        with open(name, encoding="utf-8") as handle:
            sys.stdout.write(handle.read())
"""


def write(path, text, newline="\n"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline=newline) as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def said(call, argv):
    """(status, what the call printed to stdout and to stderr), with sys.argv set to argv."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    err = io.StringIO()
    kept = sys.argv
    sys.argv = ["script"] + list(argv)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                status = call()
            except SystemExit as stop:
                status = stop.code
    finally:
        sys.argv = kept
    out.flush()
    return status, out.buffer.getvalue().decode("utf-8") + err.getvalue()


def gate():
    path = os.path.join(WORK, "gate.py")
    write(path, GATE)
    return path


def echo():
    path = os.path.join(WORK, "echo.py")
    write(path, ECHO)
    return path


class Patched(object):
    """Sets attributes of a module for the life of a with block, and then puts the old values back."""

    def __init__(self, module, **values):
        self.module = module
        self.values = values
        self.kept = {}

    def __enter__(self):
        for name, value in self.values.items():
            self.kept[name] = getattr(self.module, name)
            setattr(self.module, name, value)
        return self

    def __exit__(self, *ignored):
        for name, value in self.kept.items():
            setattr(self.module, name, value)


class TheShownFindings(unittest.TestCase):
    def test_each_shape_of_a_finding_line(self):
        tree = fresh("show")
        page = os.path.join(tree, "page.md")
        write(page, "first line\nWe read it rather than guess.\n")
        other = os.path.join(tree, "other.md")
        write(other, "the only line\n")
        name = os.path.relpath(page, ROOT).replace("\\", "/")
        listing = os.path.join(tree, "listing.txt")
        write(
            listing,
            "\n".join(
                [
                    "  prose %s:2: tier A word 'rather', banned" % name,
                    "  BREAK %s:1: a break with no quote" % other,
                    "  prose %s:99: tier A word 'far'" % name,
                    "  prose %s:1: tier A word 'gone'" % os.path.join(tree, "missing.md"),
                    "  prose a line with no mark",
                    "a line of the summary",
                ]
            ),
        )
        with Patched(show_findings, CHECK=echo(), UNREAD=echo()):
            status, text = said(show_findings.main, [listing])
            self.assertEqual(0, status)
            self.assertIn("[rather]", text)
            self.assertIn("    We read it rather than guess.", text)
            self.assertIn("[a break with no quote]", text)
            self.assertIn("<line not found>", text)
            self.assertIn("4 finding(s) with their lines", text)
            status, text = said(show_findings.main, ["--tsv", "--unread", listing])
            self.assertIn("%s\t2\trather\tWe read it rather than guess." % name, text)
            self.assertNotIn("finding(s)", text)
            status, text = said(show_findings.main, [])
            self.assertIn("0 finding(s)", text)


class TheUnreadTypes(unittest.TestCase):
    def test_the_copies_and_the_names_in_the_findings(self):
        tree = fresh("unread")
        write(os.path.join(tree, "a.cc"), "// BAD comment\n")
        write(os.path.join(tree, "b.hpp"), "// a clean comment\n")
        write(os.path.join(tree, "c.c"), "// a type that the gate reads\n")
        write(os.path.join(tree, "build", "x.cc"), "// BAD under build\n")
        apart = fresh("unread_named")
        write(os.path.join(apart, "d.cuh"), "// BAD in a named file\n")
        write(os.path.join(apart, "e.c"), "// a named file that the gate reads\n")
        room = os.path.join(WORK, "unread_room")
        with Patched(grade_unread, CHECK=gate(), ROOM=room):
            named = [tree, os.path.join(apart, "d.cuh"), os.path.join(apart, "e.c"), "--strict"]
            status, text = said(grade_unread.main, named)
            self.assertEqual(1, status)
            self.assertIn(os.path.relpath(os.path.join(tree, "a.cc"), ROOT), text)
            self.assertIn(os.path.relpath(os.path.join(apart, "d.cuh"), ROOT), text)
            self.assertNotIn("x.cc", text)
            self.assertIn("strict", text)
            self.assertIn("3 file(s) staged", text)
            self.assertIn(".md", text)
            self.assertTrue(os.path.isfile(os.path.join(room, "a__cc.c")))
        self.assertEqual([], grade_unread.gather([tree], [".cc", ".hpp"]))

    def test_a_tree_with_no_unread_type(self):
        tree = fresh("unread_none")
        write(os.path.join(tree, "src", "a.c"), "// a type that the gate reads\n")
        with Patched(grade_unread, HERE=tree):
            status, text = said(grade_unread.main, [])
        self.assertEqual(0, status)
        self.assertIn("nothing to stage", text)


class TheTexReduction(unittest.TestCase):
    def test_a_line_of_latex(self):
        self.assertEqual("Words and more", grade_tex.flatten("Words $x+1$ and \\emph{more} % a note"))
        self.assertEqual("A title", grade_tex.flatten("\\section*{A title}\\label{sec:a}"))
        self.assertEqual(" one two", grade_tex.flatten("\\(a\\) one \\[b\\] two $$c$$"))
        self.assertEqual(" kept argument", grade_tex.flatten("\\unknown[opt]{kept argument}"))
        self.assertEqual(" 50 per cent", grade_tex.flatten("\\ 50\\% per~cent"))
        self.assertEqual("deep", grade_tex.flatten("\\textbf{\\emph{\\textit{deep}}}"))
        self.assertIn(".md", grade_tex.reads_tex())

    def test_a_file_with_an_environment_that_holds_no_english(self):
        tree = fresh("tex_reduce")
        path = os.path.join(tree, "a.tex")
        write(
            path,
            "One two.\n\\begin{equation}\nx = 1\n\\end{equation}\n\\begin{itemize}\n\\item Three four.\n",
        )
        text, words = grade_tex.reduce_file(path)
        self.assertEqual(["One two.", "", "", "", " itemize", " Three four.", ""], text.split("\n"))
        self.assertEqual(5, words)

    def test_the_run_over_named_files_and_over_the_theory(self):
        tree = fresh("tex")
        write(os.path.join(tree, "theory", "a.tex"), "A BAD line.\n")
        write(os.path.join(tree, "theory", "notes.txt"), "not a tex file\n")
        write(os.path.join(tree, "theory", "deep", "b.tex"), "A clean line.\n")
        room = os.path.join(WORK, "tex_room")
        with Patched(grade_tex, CHECK=gate(), ROOM=room, THEORY=os.path.join(tree, "theory")):
            status, text = said(grade_tex.main, ["--strict"])
            self.assertEqual(1, status)
            self.assertIn(os.path.relpath(os.path.join(tree, "theory", "a.tex"), ROOT), text)
            self.assertIn("strict", text)
            self.assertIn("2 .tex file(s), 6 word(s)", text)
            status, text = said(grade_tex.main, [os.path.join(tree, "theory", "deep", "b.tex")])
            self.assertEqual(0, status)
            self.assertIn("1 .tex file(s)", text)
        with Patched(grade_tex, THEORY=fresh("tex_empty")):
            status, text = said(grade_tex.main, [])
        self.assertEqual(1, status)
        self.assertIn("no .tex found", text)


class TheFixTable(unittest.TestCase):
    def test_the_rows_of_a_table(self):
        tree = fresh("fix_rows")
        table = os.path.join(tree, "t.tsv")
        write(table, "# a comment\n\na.md\tone\\ntwo\tthree\n")
        self.assertEqual([("a.md", "one\ntwo", "three")], fix_prose.rows(table))
        write(table, "a.md\tonly two\n")
        status, text = said(lambda: fix_prose.rows(table), [])
        self.assertEqual(1, status)
        self.assertIn("t.tsv line 1: wants three tab separated fields, has 2", text)

    def test_the_line_endings_of_a_file(self):
        tree = fresh("fix_endings")
        for name, raw, ending in (("a", b"x\r\ny\r\n", "\r\n"), ("b", b"x\ry\r", "\r"), ("c", b"x\ny\n", "\n")):
            path = os.path.join(tree, name)
            with open(path, "wb") as handle:
                handle.write(raw)
            self.assertEqual(ending, fix_prose.endings(path))

    def test_a_run_of_the_table(self):
        tree = fresh("fix")
        write(os.path.join(tree, "lf.md"), "alpha one\nbeta two\n")
        write(os.path.join(tree, "crlf.c"), "gamma three\n", newline="\r\n")
        write(os.path.join(tree, "done.md"), "new text here\n")
        write(os.path.join(tree, "dup.md"), "same same\n")
        table = os.path.join(tree, "table.tsv")
        write(
            table,
            "\n".join(
                [
                    "# a comment",
                    "",
                    "lf.md\talpha one\talpha won",
                    "crlf.c\tgamma three\tgamma tree",
                    "gone.md\tx\ty",
                    "lf.md\tzzz\tqqq",
                    "done.md\told text\tnew text",
                    "dup.md\tsame\tdiff",
                    "lf.md\tbeta two\tBAD two",
                ]
            )
            + "\n",
        )
        room = os.path.join(WORK, "fix_room")
        with Patched(fix_prose, HERE=tree, CHECK=gate(), ROOM=room, TABLE=table):
            status, text = said(fix_prose.main, [])
            self.assertEqual(1, status)
            self.assertIn("would fix lf.md", text)
            self.assertIn("MISSING  gone.md", text)
            self.assertIn("STALE    lf.md", text)
            self.assertIn("AMBIGUOUS dup.md: 2 matches", text)
            self.assertIn("ERROR  lf.md: the replacement is itself a finding, 1: tier A word 'BAD'", text)
            self.assertIn("2 to apply, 1 already applied, 4 errored", text)
            status, text = said(fix_prose.main, ["--write", "--table", table])
            self.assertIn("2 applied", text)
            with open(os.path.join(tree, "crlf.c"), "rb") as handle:
                self.assertEqual(b"gamma tree\r\n", handle.read())
            with open(os.path.join(tree, "lf.md"), "rb") as handle:
                self.assertEqual(b"alpha won\nbeta two\n", handle.read())
            status, text = said(fix_prose.main, ["--table", os.path.join(tree, "none.tsv")])
            self.assertEqual(1, status)
            self.assertIn("no table at", text)
            write(table, "lf.md\tbeta two\tbeta too\n")
            status, text = said(fix_prose.main, [])
            self.assertEqual(0, status)


class TheBuiltRows(unittest.TestCase):
    def test_the_window_around_a_phrase(self):
        lines = ["one phrase here and more words", "repeat line", "repeat line", "phrase"]
        self.assertEqual((None, "phrase is not on that line"), build_fixes.window(lines, 1, "absent"))
        span, why = build_fixes.window(lines, 1, "phrase")
        self.assertEqual("one phrase here an", span)
        self.assertEqual((None, "no unique window around the phrase"), build_fixes.window(lines, 2, "repeat"))

    def test_a_plan(self):
        tree = fresh("build")
        write(os.path.join(tree, "page.md"), "one phrase here and more words\nrepeat line\nrepeat line\nphrase\n")
        plan = os.path.join(tree, "plan.tsv")
        write(
            plan,
            "\n".join(
                [
                    "# a comment",
                    "",
                    "page.md\t1\tphrase\tword",
                    "page.md\t1\tabsent\tx",
                    "page.md\t2\trepeat\tagain",
                    "page.md\t1\there\there",
                    "a row with no tab",
                ]
            )
            + "\n",
        )
        table = os.path.join(tree, "table.tsv")
        write(table, "# the table\n")
        with Patched(build_fixes, HERE=tree, TABLE=table):
            status, text = said(build_fixes.main, [])
            self.assertEqual(2, status)
            self.assertIn("A plan row is four fields", text)
            status, text = said(build_fixes.main, [plan])
            self.assertEqual(1, status)
            self.assertIn("would add page.md", text)
            self.assertIn("- one phrase here an", text)
            self.assertIn("+ one word here an", text)
            self.assertIn("SKIP  page.md:1  phrase is not on that line", text)
            self.assertIn("SKIP  page.md:2  no unique window", text)
            self.assertIn("SKIP  page.md:1  the replacement changes nothing", text)
            self.assertIn("MALFORMED", text)
            self.assertIn("1 row(s) to add, 4 skipped", text)
            status, text = said(build_fixes.main, [plan, "--write"])
            self.assertIn("1 row(s) added", text)
            with open(table, encoding="utf-8") as handle:
                self.assertEqual("# the table\npage.md\tone phrase here an\tone word here an\n", handle.read())
            write(plan, "a row with no tab\n")
            status, text = said(build_fixes.main, [plan, "--write"])
            self.assertIn("0 row(s) added, 1 skipped", text)


class ThePlannedSwaps(unittest.TestCase):
    def test_a_plan_from_the_findings(self):
        tree = fresh("plan")
        listing = os.path.join(tree, "listing.tsv")
        write(
            listing,
            "\n".join(
                [
                    "a.md\t1\trather\tWe read it rather than guessing at it.",
                    "a.md\t1\trather\tWe read it rather than guessing at it.",
                    "a.md\t2\trather\tIt is exact rather than nothing more.",
                    "a.md\t3\trather\tIt ends rather than",
                    "a.md\t4\twhich is the\tThe sum, which is the whole of it.",
                    "a.md\t5\tunknown\tno such token here",
                    "a.md\t6\ton\tWe did it on purpose.",
                    "a line with one field",
                ]
            )
            + "\n",
        )
        with Patched(plan_fixes, SHOW=echo()):
            status, text = said(plan_fixes.main, [listing])
            self.assertEqual(0, status)
            self.assertIn("a.md\t1\trather than\tinstead of", text)
            self.assertIn("a.md\t2\trather than\tand not", text)
            self.assertIn("a.md\t3\trather than\tand not", text)
            self.assertIn("a.md\t4\t, which is the whole of\t, all of", text)
            self.assertIn("no rule: a.md:5 [unknown]", text)
            self.assertIn("no rule: a.md:6 [on]", text)
            self.assertIn("4 planned, 2 left for a person", text)
            status, text = said(plan_fixes.main, [])
            self.assertIn("0 planned, 0 left", text)


class TheGradedTable(unittest.TestCase):
    def test_a_table_with_each_fault(self):
        tree = fresh("check")
        table = os.path.join(tree, "table.tsv")
        rows = ["  # an indented comment", "", "a.md\tonly two", "a.md\tit is the point\tit is exactly the point"]
        rows += ["a.md\tthe word %d of a long phrase here to cut\tword %d" % (at, at) for at in range(41)]
        rows += ["a.md\tthe one\ta long replacement of many words that a cut must shorten"]
        write(table, "\n".join(rows) + "\n")
        with Patched(check_fixes, TABLE=table):
            status, text = said(check_fixes.main, [])
            self.assertEqual(1, status)
            self.assertIn("44 rules in", text)
            self.assertIn("BREAK line 3: not three tab-separated fields", text)
            self.assertIn("BREAK line 4: the REPLACEMENT is itself banned", text)
            self.assertIn("matches  \\bis exactly (what|why|the)\\b", text)
            self.assertIn("41 rule(s) drop at least one word", text)
            self.assertIn("...", text)
            self.assertIn("... and 1 more", text)
            self.assertIn("2 rule(s) would write a banned phrase", text)
            write(table, "a.md\tone two\tthree four\n")
            status, text = said(check_fixes.main, [])
            self.assertEqual(0, status)
            self.assertIn("No rule writes a banned phrase.", text)
            self.assertIn("0 rule(s) drop", text)


class TheGrammarRates(unittest.TestCase):
    def test_the_rates_of_the_papers_and_of_a_text(self):
        tree = fresh("grammar")
        papers = os.path.join(tree, "papers")
        write(os.path.join(papers, "a.txt"), "The cache, not the disk. It runs fast.\n\nA second paragraph here.\n")
        write(os.path.join(papers, "b.txt"), "Plain words of a paper.\n")
        write(os.path.join(papers, "notes.md"), "not a paper\n")
        text = os.path.join(tree, "text.txt")
        write(text, "The pool, not the heap. A plain sentence.\n")
        with Patched(grammar_evidence, PAPERS=papers):
            self.assertEqual(["Plain words of a paper.", ""], grammar_evidence.papers_lines()[-2:])
            status, out = said(grammar_evidence.main, [])
            self.assertEqual(0, status)
            self.assertIn("words of papers", out)
            self.assertIn("GRAMMAR_RATE = dict(zip(ISMS, (", out)
            self.assertNotIn("text 1", out)
            status, out = said(grammar_evidence.main, [text])
            self.assertIn("words of %s" % text, out)
            self.assertIn("text 1", out)
        with Patched(grammar_evidence, PAPERS=os.path.join(tree, "none")):
            status, out = said(grammar_evidence.main, [])
        self.assertEqual(4, status)
        self.assertIn("no papers at", out)


class ThePrograms(unittest.TestCase):
    def test_each_script_runs_as_a_program(self):
        tree = fresh("programs")
        page = os.path.join(tree, "page.md")
        write(page, "A short page of plain words.\n")
        tex = os.path.join(tree, "page.tex")
        write(tex, "A short page of plain words.\n")
        calls = {
            "build_fixes.py": ([], 2),
            "check_fixes.py": ([], 0),
            "fix_prose.py": ([], 0),
            "grade_tex.py": ([tex], 0),
            "grade_unread.py": ([tree], 0),
            "grammar_evidence.py": ([], None),
            "plan_fixes.py": ([page], 0),
            "show_findings.py": ([page], 0),
        }
        for name, (argv, status) in sorted(calls.items()):
            done = subprocess.run(
                [sys.executable, os.path.join(HERE, name)] + argv,
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=dict(os.environ, PYTHONIOENCODING="utf-8"),
            )
            if status is not None:
                self.assertEqual(status, done.returncode, name + done.stdout + done.stderr)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
