#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_tests_run: a test that no main() runs, and the suites with a generated runner."""

import contextlib
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_tests_run as tests_run  # noqa: E402

CASES = "void test_one(void)\n{\n}\n\nstatic void test_two()\n{\n}\n\nvoid test_helper(int at)\n{\n}\n"
OWN_MAIN = "int main(void)\n{\n    RUN_TEST(test_one);\n"


def said(suites):
    out = io.StringIO()
    with mock.patch.object(tests_run, "suites_of", return_value=suites), contextlib.redirect_stdout(out):
        code = tests_run.main([])
    return code, out.getvalue()


class TheTests(unittest.TestCase):
    def test_a_test_that_the_main_leaves_out(self):
        code, text = said({"test/env/a": {"test/env/a/a.c": CASES + OWN_MAIN + "}\n"}})
        self.assertEqual(1, code)
        self.assertIn("test/env/a/a.c: test_two", text)
        self.assertNotIn("test_one", text)
        self.assertNotIn("test_helper", text)

    def test_a_main_in_another_file_of_the_suite(self):
        texts = {"test/env/a/a.c": CASES, "test/env/a/main.c": OWN_MAIN + "    RUN_TEST(test_two, 4);\n}\n"}
        code, text = said({"test/env/a": texts})
        self.assertEqual(0, code)
        self.assertIn("1 suites, and 1 with a main() of their own", text)

    def test_a_suite_with_a_generated_runner_needs_no_name(self):
        own = {"test/env/b/b.c": OWN_MAIN + "}\n"}
        self.assertEqual(0, said({"test/env/a": {"test/env/a/a.c": CASES}, "test/env/b": own})[0])

    def test_a_tree_with_no_main_is_a_failure(self):
        self.assertEqual(1, said({"test/env/a": {"test/env/a/a.c": CASES}})[0])

    def test_this_tree(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(0, tests_run.main([]), out.getvalue())


if __name__ == "__main__":
    unittest.main()
