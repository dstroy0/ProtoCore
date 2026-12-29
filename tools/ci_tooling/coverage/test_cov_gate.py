#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for cov_gate: each planted loss of coverage stops the gate, and the record never goes up.

Usage: python tools/ci_tooling/coverage/test_cov_gate.py
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.coverage import cov_gate

LINE = '<lineToCover lineNumber="%d" covered="%s" branchesToCover="2" coveredBranches="%d" />'


class Gate(unittest.TestCase):
    def setUp(self):
        os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
        self.tree = tempfile.mkdtemp(dir=os.path.join(ROOT, "build"))
        self.addCleanup(shutil.rmtree, self.tree, True)
        self.record = os.path.join(self.tree, "coverage_record.tsv")
        self.report = os.path.join(self.tree, "coverage.xml")
        self.shown = os.path.join(self.tree, "conditions.tsv")
        self.conditions({"src/a.c": 1})
        for name in ("a.c", "b.c", "b.h"):
            self.source(name, "int one;\n")
        self.rows("src/a.c\t1\t1\t1", "src/b.c\tnone\tnone\tnone")
        self.measure({"src/a.c": [(False, 1), (True, 2)]})

    def source(self, name, text):
        os.makedirs(os.path.join(self.tree, "src"), exist_ok=True)
        with open(os.path.join(self.tree, "src", name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def rows(self, *rows):
        with open(self.record, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join((cov_gate.HEAD,) + rows) + "\n")

    def conditions(self, left):
        with open(self.shown, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(
                "file\toutcomes\tnot shown\nsrc/b.h\t2\t0\n" + "".join("%s\t8\t%d\n" % one for one in left.items())
            )

    def measure(self, files):
        with open(self.report, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('<coverage version="1">')
            for name, lines in files.items():
                fh.write('<file path="%s">' % name)
                for number, (covered, branches) in enumerate(lines, 1):
                    fh.write(LINE % (number, "true" if covered else "false", branches))
                fh.write("</file>")
            fh.write("</coverage>")

    def gate(self, what="--check"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cov_gate.main(
                [
                    what,
                    "--report",
                    self.report,
                    "--conditions",
                    self.shown,
                    "--record",
                    self.record,
                    "--root",
                    self.tree,
                ]
            )
        return code, out.getvalue()

    def refused(self, text):
        code, out = self.gate()
        self.assertEqual(1, code)
        self.assertIn(text, out)

    def lower(self):
        self.assertEqual(0, self.gate("--lower")[0])
        with open(self.record, encoding="utf-8") as fh:
            return fh.read().splitlines()[1:]

    def test_the_accepted_counts(self):
        code, out = self.gate()
        self.assertEqual(0, code)
        self.assertIn("1 files measured, 1 not measured", out)
        self.assertIn("with no test: 1 lines, 1 branches, 1 conditions; 0 failures", out)

    def test_a_line_loses_its_test(self):
        self.measure({"src/a.c": [(False, 1), (False, 2)]})
        self.refused("src/a.c: 2 lines with no test, and the record accepts 1")

    def test_a_branch_loses_its_test(self):
        self.measure({"src/a.c": [(False, 1), (True, 1)]})
        self.refused("src/a.c: 2 branches with no test, and the record accepts 1")

    def test_a_condition_loses_its_test(self):
        self.conditions({"src/a.c": 2})
        self.refused("src/a.c: 2 conditions with no test, and the record accepts 1")

    def test_a_table_with_no_row(self):
        with open(self.shown, "w", encoding="utf-8") as fh:
            fh.write("file\toutcomes\tnot shown\n")
        self.assertRaises(SystemExit, self.gate)
        self.assertRaises(SystemExit, self.gate, "--lower")

    def test_the_first_count_of_a_kind(self):
        self.rows("src/a.c\t1\t1\tfirst", "src/b.c\tnone\tnone\tnone")
        self.conditions({"src/a.c": 7})
        self.assertEqual(0, self.gate()[0])
        self.assertEqual("src/a.c\t1\t1\t7", self.lower()[0])
        self.conditions({"src/a.c": 8})
        self.refused("src/a.c: 8 conditions with no test, and the record accepts 7")

    def test_a_new_file_needs_all_of_it(self):
        self.measure({"src/a.c": [(False, 1)], "src/b.h": [(True, 1)]})
        self.refused("src/b.h: 1 branches with no test, and the record accepts 0")

    def test_a_file_that_no_build_measures(self):
        self.source("c.c", "int three;\n")
        self.refused("src/c.c: no host build measures it")

    def test_a_shim_has_no_row(self):
        os.makedirs(os.path.join(self.tree, "src", "ports", "arduino"))
        self.source("ports/arduino/d.c", '#include "d.c"\n')
        self.assertEqual(0, self.gate()[0])

    def test_a_file_that_leaves_the_report(self):
        self.measure({})
        self.refused("src/a.c: no host build measures it")

    def test_a_mark(self):
        for mark in ("GCOVR_EXCL_LINE", "GCOVR_EXCL_BR_START", "LCOV_EXCL_STOP"):
            self.source("b.h", "int one;\nint two; // %s\n" % mark)
            self.refused("src/b.h:2: a mark hides code from the measurement")

    def test_the_record_goes_down_only(self):
        self.measure({"src/a.c": [(True, 2), (False, 0)], "src/b.c": [(False, 2)]})
        self.assertEqual(["src/a.c\t1\t1\t1", "src/b.c\t1\t0\t0"], self.lower())
        self.conditions({})
        self.measure({"src/a.c": [(True, 2)], "src/b.c": [(True, 1)]})
        self.assertEqual([], self.lower())

    def test_a_file_that_leaves_the_report_keeps_its_row(self):
        self.measure({})
        self.assertEqual(["src/a.c\t1\t1\t1", "src/b.c\tnone\tnone\tnone"], self.lower())

    def test_a_file_that_is_gone_has_no_row(self):
        os.remove(os.path.join(self.tree, "src", "a.c"))
        self.assertEqual(["src/b.c\tnone\tnone\tnone"], self.lower())

    def test_a_record_that_is_not_one(self):
        self.rows("src/a.c\t1\t1\t1", "src/a.c\t2\t2\t2")
        self.assertRaises(SystemExit, self.gate)
        self.rows("src/a.c\t1\t1")
        self.assertRaises(SystemExit, self.gate)
        with open(self.record, "w", encoding="utf-8") as fh:
            fh.write("\n")
        self.assertRaises(SystemExit, self.gate)


class Tree(unittest.TestCase):
    """The report and the record of this repository, with one line of the report changed."""

    def state(self, report, texts):
        return cov_gate.state(report, cov_gate.CONDITIONS, texts)

    def test_one_line_of_the_real_report(self):
        with open(cov_gate.REPORT, encoding="utf-8") as fh:
            text = fh.read()
        texts = cov_gate.sources(ROOT)
        record = cov_gate.lowered(self.state(cov_gate.REPORT, texts), cov_gate.read_record(cov_gate.RECORD))
        folder = tempfile.mkdtemp(dir=os.path.join(ROOT, "build"))
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "coverage.xml")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text.replace('covered="true"', 'covered="false"', 1))
        before = cov_gate.losses(self.state(cov_gate.REPORT, texts), record)
        after = cov_gate.losses(self.state(path, texts), record)
        self.assertEqual(len(before) + 1, len(after))


if __name__ == "__main__":
    unittest.main()
