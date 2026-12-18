#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for check_matrix_outputs, the guard over the files that the test matrix generates.
#
#   Usage:  python tools/ci_tooling/check/test_check_matrix_outputs.py
#
# The tests replace subprocess.run. Thus each one sets the exit status of each generator, and no generator runs. One
# test runs the two real generators over the tree, which must match its own matrix.

import os
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_matrix_outputs


def statuses(*codes):
    """A stand-in for subprocess.run that gives the exit statuses in order, and records each command."""
    calls = []
    results = iter(codes)

    def run(command, **options):
        calls.append(command)
        return subprocess.CompletedProcess(command, next(results), "", "")

    return run, calls


class TheGuardReadsEachGenerator(unittest.TestCase):
    def test_both_current_is_ok(self):
        run, calls = statuses(0, 0)
        with mock.patch.object(check_matrix_outputs.subprocess, "run", run), mock.patch("builtins.print"):
            self.assertEqual(check_matrix_outputs.main([]), 0)
        self.assertEqual([command[1:] for command in calls], [list(c[1]) for c in check_matrix_outputs.CHECKS])

    def test_a_stale_ini_fails_and_names_the_fix(self):
        run, _ = statuses(1, 0)
        with mock.patch.object(check_matrix_outputs.subprocess, "run", run), mock.patch("builtins.print") as said:
            self.assertEqual(check_matrix_outputs.main([]), 1)
        text = " ".join(str(call.args[0]) for call in said.call_args_list)
        self.assertIn("platformio.ini", text)
        self.assertIn("env gen", text)
        self.assertNotIn("CMakeLists", text)

    def test_a_stale_cmake_file_fails_and_names_the_fix(self):
        run, _ = statuses(0, 1)
        with mock.patch.object(check_matrix_outputs.subprocess, "run", run), mock.patch("builtins.print") as said:
            self.assertEqual(check_matrix_outputs.main([]), 1)
        text = " ".join(str(call.args[0]) for call in said.call_args_list)
        self.assertIn("test/CMakeLists.txt", text)
        self.assertIn("build cmake", text)

    def test_each_generator_runs_when_the_first_is_stale(self):
        run, calls = statuses(1, 1)
        with mock.patch.object(check_matrix_outputs.subprocess, "run", run), mock.patch("builtins.print"):
            self.assertEqual(check_matrix_outputs.main([]), 1)
        self.assertEqual(len(calls), 2)


class TheTreeMatchesItsMatrix(unittest.TestCase):
    def test_the_tree(self):
        with mock.patch("builtins.print"):
            self.assertEqual(check_matrix_outputs.main([]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
