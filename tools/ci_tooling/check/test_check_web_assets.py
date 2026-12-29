#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for check_web_assets, the guard over the generated web assets.
#
#   Usage:  python tools/ci_tooling/check/test_check_web_assets.py
#
# One test runs the generator over the tree, which must match its own documents. The other test gives the generator the
# version line of a different release, and writes no file.

import os
import sys
import unittest
from unittest import mock

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_web_assets  # noqa: E402


class TheGuardReadsTheTwoFiles(unittest.TestCase):
    def test_the_tree(self):
        with mock.patch("builtins.print"):
            self.assertEqual(0, check_web_assets.main([]))

    def test_the_version_line_of_a_different_release_fails(self):
        assets = check_web_assets.build_assets
        first, _, rest = assets.BANNER.partition("\n")
        self.assertIn("ProtoCore v", first)
        with mock.patch.object(assets, "BANNER", "// ProtoCore v0.0.0\n" + rest):
            with mock.patch("builtins.print") as said:
                self.assertEqual(1, check_web_assets.main([]))
        text = " ".join(str(call.args[0]) for call in said.call_args_list)
        self.assertIn("web_assets.h", text)
        self.assertIn("web_assets.c", text)
        self.assertIn("build_assets", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
