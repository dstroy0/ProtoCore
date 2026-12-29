#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_tests_skipped: a case that skips itself in each build, and one that another build runs."""

import argparse
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_tests_skipped as skipped  # noqa: E402

PASS, FAIL, SKIP = "\u2705", "\u274c", skipped.SKIPPED


def section(suite, env, rows):
    """One section of the report, with its header and the rows of its cases."""
    lines = ["## %s - %s - %s %d passed" % (suite, env, PASS, len(rows)), "", "|   # | Test | Status | Description |"]
    lines += ["| --: | :--- | :----: | :---------- |"]
    lines += ["| %3d | `%s` |   %s   | words |" % (at, test, mark) for at, (test, mark) in enumerate(rows, 1)]
    return "\n".join(lines) + "\n\n"


def said(text):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "report.md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = skipped.main([path])
    return code, out.getvalue()


class TheReport(unittest.TestCase):
    def test_a_case_that_no_build_runs(self):
        one = section("test_a", "native_a", [("test_one", PASS), ("test_two", SKIP)])
        two = section("test_a", "native_b", [("test_one", SKIP), ("test_two", SKIP)])
        code, text = said(one + two)
        self.assertEqual(1, code)
        self.assertIn("test_a: test_two (native_a, native_b)", text)
        self.assertNotIn("test_one", text)

    def test_another_build_runs_it(self):
        one = section("test_a", "native_a", [("test_one", SKIP)])
        two = section("test_a", "native_b", [("test_one", FAIL)])
        code, text = said(one + two)
        self.assertEqual(0, code)
        self.assertIn("1 cases, and another build runs each of the 1 that skip", text)

    def test_the_same_name_in_another_suite_is_another_case(self):
        one = section("test_a", "native_a", [("test_one", SKIP)])
        two = section("test_b", "native_b", [("test_one", PASS)])
        self.assertEqual(1, said(one + two)[0])

    def test_a_merge_drops_a_suite_that_left_its_environment(self):
        spec = importlib.util.spec_from_file_location("the_harness", os.path.join(ROOT, "test", "harness.py"))
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)

        def report(sections):
            names = "".join("| %s | %s | 1 | %s | - |\n" % (suite, env, PASS) for suite, env in sections)
            table = "| Suite | Environment | Tests | Status | Duration |\n| :-- | :-- | --: | :-: | --: |\n"
            return "# Test Report\n\n## Summary\n\n%s%s\n" % (table, names) + "".join(
                section(suite, env, [("test_one", PASS)]) for suite, env in sections
            )

        with tempfile.TemporaryDirectory() as folder:
            paths = [os.path.join(folder, name) for name in ("committed.md", "partial.md", "out.md")]
            for path, sections in zip(
                paths,
                ([("test_a", "native_a"), ("test_b", "native_a"), ("test_b", "native_b")], [("test_a", "native_a")]),
            ):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(report(sections))
            with contextlib.redirect_stdout(io.StringIO()):
                harness.cmd_report_merge(argparse.Namespace(committed=paths[0], partial=paths[1], out=paths[2]))
            with open(paths[2], encoding="utf-8") as handle:
                cases = skipped.read(handle.read())
        self.assertEqual(
            {("test_a", "test_one"): {"native_a": True}, ("test_b", "test_one"): {"native_b": True}}, cases
        )

    def test_a_report_with_no_case_is_a_failure(self):
        self.assertEqual(1, said("# Test Report\n")[0])


if __name__ == "__main__":
    unittest.main()
