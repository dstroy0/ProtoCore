#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for submodules, the submodule paths of this tree.
#
#   Usage:  python tools/ci_tooling/test_submodules.py

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
WORK = os.path.join(ROOT, "build", "test_submodules")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling import submodules  # noqa: E402


class TheSubmodules(unittest.TestCase):
    def test_the_three_libraries_are_submodules_in_each_form(self):
        self.assertEqual(("include/MMgr/", "include/embedded_types/", "include/idemIP/"), submodules.PATHS)
        self.assertTrue(submodules.is_submodule("include/MMgr/src/clz/clz.c"))
        self.assertTrue(submodules.is_submodule("./include/idemIP"))
        self.assertTrue(submodules.is_submodule("include\\embedded_types\\include\\embed_types.h"))
        self.assertFalse(submodules.is_submodule("include/CMakeLists.txt"))
        self.assertFalse(submodules.is_submodule("include/MMgrX/a.c"))

    def test_a_tree_with_no_gitmodules_has_no_submodules(self):
        os.makedirs(WORK, exist_ok=True)
        self.assertEqual((), submodules.paths(WORK))


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
