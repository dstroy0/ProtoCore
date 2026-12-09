#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for ci.py, the one entry point of each CI operation.
#
#   Usage:  python tools/ci_tooling/test_ci.py
#
# The tests run ci.py in this process, as the workflows run it. One test runs the guards that the Format Code workflow
# runs, over this tree. Each guard must pass, as it must pass in CI.

import contextlib
import io
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling import ci

TABLES = (ci.GEN, ci.CHECK, ci.COV, ci.SONAR)


def run(*argv):
    """The exit status of ci.py with these arguments, and the text that it printed."""
    text = io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        parsed = ci.build_parser().parse_args(list(argv))
        status = parsed.fn(parsed)
    return status, text.getvalue()


class EachTableNamesAModule(unittest.TestCase):
    def test_each_module_is_on_disk(self):
        for table in TABLES:
            for name, suffix in table.items():
                path = os.path.join(HERE, *suffix.split(".")) + ".py"
                self.assertTrue(os.path.isfile(path), "%s names %s, and %s is absent" % (name, suffix, path))

    def test_each_default_name_is_in_its_table(self):
        self.assertLessEqual(set(ci.GEN_DEFAULT), set(ci.GEN))
        self.assertLessEqual(set(ci.CHECK_DEFAULT), set(ci.CHECK))
        self.assertLessEqual(set(ci.CHECK_ARGS), set(ci.CHECK))
        self.assertLessEqual(set(ci.BASELINE_ARGS), set(ci.CHECK))
        self.assertLessEqual(set(ci.BASELINE_DEFAULT), set(ci.BASELINE_ARGS))

    def test_no_default_name_occurs_twice(self):
        self.assertEqual(len(ci.GEN_DEFAULT), len(set(ci.GEN_DEFAULT)))
        self.assertEqual(len(ci.CHECK_DEFAULT), len(set(ci.CHECK_DEFAULT)))


class TheParserDispatches(unittest.TestCase):
    def test_list_prints_each_module(self):
        status, text = run("list")
        self.assertEqual(status, 0)
        for table in TABLES:
            for suffix in table.values():
                self.assertIn(suffix, text)

    def test_help_prints_each_command(self):
        status, text = run("help")
        self.assertEqual(status, 0)
        for command in ("list", "help", "gen", "check", "baseline", "cov", "sonar", "fmt"):
            self.assertIn("### ci.py %s" % command, text)

    def test_help_of_one_command(self):
        status, text = run("help", "fmt")
        self.assertEqual(status, 0)
        self.assertIn("shfmt", text)

    def test_help_of_an_unknown_command_is_2(self):
        status, text = run("help", "no_such_command")
        self.assertEqual(status, 2)
        self.assertIn("no such command: no_such_command", text)

    def test_an_unknown_guard_is_2(self):
        status, text = run("check", "no_such_guard")
        self.assertEqual(status, 2)
        self.assertIn("unknown: no_such_guard", text)

    def test_an_unknown_name_does_not_stop_the_next_one(self):
        status, text = run("check", "no_such_guard", "frame_specs")
        self.assertEqual(status, 2)
        self.assertIn("ok   frame_specs", text)


class TheTreePassesEachGuardThatCiRuns(unittest.TestCase):
    def test_check(self):
        status, text = run("check")
        self.assertEqual(status, 0, text[-4000:])
        for name in ci.CHECK_DEFAULT:
            self.assertIn("ok   %s" % name, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
