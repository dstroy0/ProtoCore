#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for check_coverage_xml, the guard over test/coverage.xml.
#
#   Usage:  python tools/ci_tooling/check/test_check_coverage_xml.py
#
# Each test builds a real git repository under build/, and commits a source file and a report into it. The guard
# then reads the tree that the report measured. One test runs the guard over the report of this tree.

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
        self.assertEqual(repo.check(), [])

    def test_a_report_with_new_changes_reads_the_working_tree(self):
        repo = Repository("new_report")
        repo.write(SOURCE, lines(10))
        repo.write(REPORT, report_text(SOURCE, 9))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(5))
        repo.commit(SOURCE)
        repo.write(REPORT, report_text(SOURCE, 9, 10))
        bad = repo.check()
        self.assertEqual(len(bad), 2)
        self.assertIn("line 9 cited, the file has 5", bad[0])

    def test_a_staged_report_reads_the_working_tree(self):
        repo = Repository("staged_report")
        repo.write(SOURCE, lines(10))
        repo.write(REPORT, report_text(SOURCE, 9))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(5))
        repo.write(REPORT, report_text(SOURCE, 7))
        repo.git("add", SOURCE, REPORT)
        self.assertEqual(repo.check(), ["%s: line 7 cited, the file has 5 - the report predates an edit" % SOURCE])

    def test_a_line_past_the_end_in_the_measured_tree_fails(self):
        repo = Repository("past_the_end")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text(SOURCE, 5))
        repo.commit(SOURCE, REPORT)
        repo.write(SOURCE, lines(10))
        repo.commit(SOURCE)
        self.assertEqual(repo.check(), ["%s: line 5 cited, the file has 4 - the report predates an edit" % SOURCE])

    def test_a_path_absent_from_the_measured_tree_fails(self):
        repo = Repository("absent_path")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text("src/later.c", 1))
        repo.commit(SOURCE, REPORT)
        repo.write("src/later.c", lines(4))
        repo.commit("src/later.c")
        absent = "src/later.c: path does not resolve to a file in the tree that the report measured"
        self.assertEqual(repo.check(), [absent])

    def test_a_directory_at_the_path_fails(self):
        repo = Repository("directory_path")
        repo.write(SOURCE, lines(4))
        repo.write(REPORT, report_text("src", 1))
        repo.commit(SOURCE, REPORT)
        self.assertEqual(repo.check(), ["src: path does not resolve to a file in the tree that the report measured"])

    def test_a_report_that_no_commit_wrote_reads_the_working_tree(self):
        repo = Repository("no_commit")
        repo.write(SOURCE, lines(3))
        repo.write(REPORT, report_text(SOURCE, 3, 4))
        self.assertEqual(repo.check(), ["%s: line 4 cited, the file has 3 - the report predates an edit" % SOURCE])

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
        self.assertEqual(repo.check(), [])


class TheTreeReportIsClean(unittest.TestCase):
    def test_the_tree(self):
        report = os.path.join(check_coverage_xml.ROOT, *REPORT.split("/"))
        if os.path.isfile(report):
            self.assertEqual(check_coverage_xml.check(report), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
