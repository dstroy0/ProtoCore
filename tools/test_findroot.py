#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for findroot, which gives each tool the root of the checkout.
#
#   Usage:  python tools/test_findroot.py

import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import findroot


class TheRoot(unittest.TestCase):
    def test_the_root_holds_the_markers(self):
        self.assertEqual(os.path.normcase(ROOT), os.path.normcase(findroot.root()))
        self.assertEqual(os.path.join(findroot.root(), "src"), findroot.at("src"))

    def test_a_path_under_the_root_is_relative_and_posix(self):
        self.assertEqual("tools/findroot.py", findroot.rel(os.path.join(HERE, "findroot.py")))
        self.assertEqual("tools/test_findroot.py", findroot.here(os.path.abspath(__file__)))

    def test_the_top_of_the_drive_has_no_root(self):
        top = os.path.abspath(os.sep)
        with self.assertRaises(SystemExit) as stopped:
            findroot.find_root(top)
        self.assertIn("no root above", str(stopped.exception))

    def test_the_script_prints_the_root(self):
        run = subprocess.run([sys.executable, os.path.join(HERE, "findroot.py")], capture_output=True, text=True)
        self.assertEqual(0, run.returncode)
        self.assertEqual(os.path.normcase(ROOT), os.path.normcase(run.stdout.strip()))


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
