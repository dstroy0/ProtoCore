#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for check_coverage_xml, the guard over test/coverage.xml.
#
#   Usage:  python tools/ci_tooling/check/test_check_coverage_xml.py
#
# Each test builds a real git repository under build/, and commits a source file and a report into it. The guard
# then reads the tree that the report measured. One test runs the guard over the report of this tree.

import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_coverage_xml

WORK = os.path.join(check_coverage_xml.ROOT, "build", "test_check_coverage_xml")
SOURCE = "src/unit.c"
REPORT = "test/coverage.xml"


def report_text(path, *lines):
    """A generic coverage report with one file, and a covered entry for each line number."""
    entries = "".join('<lineToCover lineNumber="%d" covered="true"/>' % line for line in lines)
    return '<coverage version="1"><file path="%s">%s</file></coverage>\n' % (path, entries)


class Repository:
    """A git repository under build/, with no user configuration from outside it."""

    def __init__(self, name, init=True):
        self.root = os.path.join(WORK, name)
        shutil.rmtree(self.root, ignore_errors=True)
        os.makedirs(os.path.join(self.root, "src"))
        os.makedirs(os.path.join(self.root, "test"))
        if init:
            self.git("init", "-q")

    def git(self, *args):
        command = ["git", "-C", self.root, "-c", "user.name=test", "-c", "user.email=test@example.invalid"]
        command += ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args]
        subprocess.run(command, check=True, capture_output=True)

    def write(self, path, text):
        with open(os.path.join(self.root, *path.split("/")), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def commit(self, *paths):
        self.git("add", *paths)
        self.git("commit", "-q", "-m", "step")

    def check(self):
        return check_coverage_xml.check(os.path.join(self.root, *REPORT.split("/")), self.root)


def lines(count):
    return "".join("line %d\n" % line for line in range(1, count + 1))


class TheGuardReadsTheTreeThatTheReportMeasured(unittest.TestCase):
    def test_a_later_source_edit_leaves_the_committed_report_clean(self):
        repo = Repository("later_edit")
        repo.write(SOURCE, lines(10))
        repo.write(REPORT, report_text(SOURCE, 9, 10))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(5))
        repo.commit(SOURCE)
        self.assertEqual([], repo.check())

    def test_a_report_with_new_changes_reads_the_working_tree(self):
        repo = Repository("new_report")
        repo.write(SOURCE, lines(10))
        repo.write(REPORT, report_text(SOURCE, 9))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(5))
        repo.commit(SOURCE)
        repo.write(REPORT, report_text(SOURCE, 9, 10))
        bad = repo.check()
        self.assertEqual(2, len(bad))
        self.assertIn("line 9 cited, the file has 5", bad[0])

    def test_a_staged_report_reads_the_working_tree(self):
        repo = Repository("staged_report")
        repo.write(SOURCE, lines(10))
        repo.write(REPORT, report_text(SOURCE, 9))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(5))
        repo.write(REPORT, report_text(SOURCE, 7))
        repo.git("add", SOURCE, REPORT)
        self.assertEqual(["%s: line 7 cited, the file has 5 - the report predates an edit" % SOURCE], repo.check())

    def test_a_line_past_the_end_in_the_measured_tree_fails(self):
        repo = Repository("past_the_end")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text(SOURCE, 5))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(10))
        repo.commit(SOURCE)
        self.assertEqual(["%s: line 5 cited, the file has 4 - the report predates an edit" % SOURCE], repo.check())

    def test_a_path_absent_from_the_measured_tree_fails(self):
        repo = Repository("absent_path")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text("src/later.c", 1))
        repo.commit(SOURCE, REPORT)
        repo.write("src/later.c", lines(4))
        repo.commit("src/later.c")
        absent = "src/later.c: path does not resolve to a file in the tree that the report measured"
        self.assertEqual([absent], repo.check())

    def test_a_directory_at_the_path_fails(self):
        repo = Repository("directory_path")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text("src", 1))
        repo.commit(SOURCE, REPORT)
        self.assertEqual(["src: path does not resolve to a file in the tree that the report measured"], repo.check())

    def test_a_report_that_no_commit_wrote_reads_the_working_tree(self):
        repo = Repository("no_commit")
        repo.write(SOURCE, lines(3))
        repo.write(REPORT, report_text(SOURCE, 3, 4))
        self.assertEqual(["%s: line 4 cited, the file has 3 - the report predates an edit" % SOURCE], repo.check())

    def test_each_path_of_many_reads_its_own_file(self):
        repo = Repository("many_paths")
        paths = ["src/file_%d.c" % number for number in range(1, 41)]
        for number, path in enumerate(paths, 1):
            repo.write(path, lines(number))
        entries = "".join(
            '<file path="%s"><lineToCover lineNumber="%d" covered="false"/></file>' % (p, n)
            for n, p in enumerate(paths, 1)
        )
        repo.write(REPORT, '<coverage version="1">%s</coverage>\n' % entries)
        repo.commit(*paths, REPORT)
        for path in paths:
            repo.write(path, "")
        repo.commit(*paths)
        self.assertEqual([], repo.check())


class TheSchema(unittest.TestCase):
    def check_text(self, name, text):
        repo = Repository(name)
        repo.write(SOURCE, lines(3))
        repo.write(REPORT, text)
        return repo.check()

    def test_a_report_that_is_not_xml(self):
        bad = self.check_text("not_xml", "<coverage")
        self.assertEqual(1, len(bad))
        self.assertTrue(bad[0].startswith("not well-formed XML: "))

    def test_the_root(self):
        bad = self.check_text("root", '<report version="2"><note/><file/></report>')
        self.assertEqual(
            [
                "root element is <report>, must be <coverage>",
                "root must carry version=\"1\", found '2'",
                "<note> under the root, only <file> is allowed",
                "<file> without a path attribute",
            ],
            bad,
        )

    def test_each_line(self):
        rows = (
            "<note/>"
            '<lineToCover lineNumber="0" covered="true"/>'
            '<lineToCover lineNumber="x" covered="true"/>'
            '<lineToCover lineNumber="1"/>'
            '<lineToCover lineNumber="1" covered="yes"/>'
            '<lineToCover lineNumber="+2" covered="1" branchesToCover="-1" coveredBranches="a"/>'
            '<lineToCover lineNumber="3" covered="0" branchesToCover="2" coveredBranches="3"/>'
            '<lineToCover lineNumber="3" covered="false" branchesToCover="2"/>'
        )
        bad = self.check_text("lines", '<coverage version="1"><file path="%s">%s</file></coverage>' % (SOURCE, rows))
        self.assertEqual(
            [
                SOURCE + ": <note> under <file>, only <lineToCover> is allowed",
                SOURCE + ": lineNumber '0' is not a positive integer",
                SOURCE + ": lineNumber 'x' is not a positive integer",
                SOURCE + ":1: covered is mandatory",
                SOURCE + ": line 1 is described more than once",
                SOURCE + ":1: covered='yes' is not a boolean",
                SOURCE + ":2: branchesToCover='-1' is not a non-negative integer",
                SOURCE + ":2: coveredBranches='a' is not a non-negative integer",
                SOURCE + ":3: coveredBranches 3 exceeds branchesToCover 2",
                SOURCE + ": line 3 is described more than once",
            ],
            bad,
        )

    def test_an_empty_file_has_no_lines(self):
        repo = Repository("empty_file")
        repo.write(SOURCE, "")
        repo.write(REPORT, report_text(SOURCE, 1))
        self.assertEqual([SOURCE + ": line 1 cited, the file has 0 - the report predates an edit"], repo.check())

    def test_a_report_that_git_does_not_track_reads_the_working_tree(self):
        repo = Repository("untracked_report")
        repo.write(SOURCE, lines(3))
        repo.commit(SOURCE)
        repo.write(REPORT, report_text(SOURCE, 4))
        self.assertEqual([SOURCE + ": line 4 cited, the file has 3 - the report predates an edit"], repo.check())


class TheGit(unittest.TestCase):
    def test_no_git_reads_the_working_tree(self):
        kept = subprocess.run

        def absent(*args, **kwargs):
            raise OSError("no git")

        subprocess.run = absent
        try:
            self.assertIsNone(check_coverage_xml.git_output(WORK, "status"))
        finally:
            subprocess.run = kept

    def test_a_failed_read_of_the_commit_stops(self):
        repo = Repository("no_repository")
        with self.assertRaises(SystemExit) as stop:
            check_coverage_xml.commit_line_counts("0" * 40, [SOURCE], os.path.join(repo.root, "absent"))
        self.assertIn("git cat-file failed", str(stop.exception.code))


def run_main(*argv):
    kept = sys.argv
    sys.argv = ["check_coverage_xml", *argv]
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = check_coverage_xml.main()
    finally:
        sys.argv = kept
    return status, out.getvalue(), err.getvalue()


class TheProgram(unittest.TestCase):
    def test_no_report(self):
        absent = "build/test_check_coverage_xml/absent.xml"
        self.assertEqual((0, "no coverage report at %s - nothing to check\n" % absent, ""), run_main(absent))
        self.assertEqual((0, "", ""), run_main(absent, "--quiet"))

    def test_a_clean_report(self):
        os.makedirs(WORK, exist_ok=True)
        clean = os.path.join(WORK, "clean.xml")
        with open(clean, "w", encoding="utf-8") as fh:
            fh.write(report_text("tools/ci_tooling/check/check_coverage_xml.py", 1))
        self.assertEqual((0, "%s is a valid generic coverage report.\n" % clean, ""), run_main(clean))
        self.assertEqual((0, "", ""), run_main(clean, "-q"))

    def test_a_report_with_many_violations(self):
        os.makedirs(WORK, exist_ok=True)
        broken = os.path.join(WORK, "broken.xml")
        with open(broken, "w", encoding="utf-8") as fh:
            fh.write('<coverage version="1">%s</coverage>' % ("<file/>" * 42))
        status, out, err = run_main(broken)
        self.assertEqual((1, ""), (status, out))
        self.assertIn("42 violation(s) of the SonarQube generic coverage format", err)
        self.assertIn("  ... and 2 more", err)
        with open(broken, "w", encoding="utf-8") as fh:
            fh.write('<coverage version="1"><file/></coverage>')
        status, out, err = run_main(broken)
        self.assertEqual(1, status)
        self.assertIn("1 violation(s)", err)
        self.assertNotIn("more", err)

    def test_the_script(self):
        script = os.path.join(HERE, "check_coverage_xml.py")
        done = subprocess.run([sys.executable, script, "build/test_check_coverage_xml/absent.xml", "-q"])
        self.assertEqual(0, done.returncode)


class TheTreeReportIsClean(unittest.TestCase):
    def test_the_tree(self):
        report = os.path.join(check_coverage_xml.ROOT, *REPORT.split("/"))
        if os.path.isfile(report):
            self.assertEqual([], check_coverage_xml.check(report))


if __name__ == "__main__":
    unittest.main(verbosity=2)
