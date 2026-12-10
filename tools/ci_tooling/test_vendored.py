#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for vendored, the list of the files of MMgr, embedded_types and idemIP in this tree.
#
#   Usage:  python tools/ci_tooling/test_vendored.py

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling import vendored  # noqa: E402


class TheList(unittest.TestCase):
    def test_a_directory_or_a_file_of_the_list_is_vendored_in_each_form(self):
        self.assertTrue(vendored.is_vendored("src/clz/clz.h"))
        self.assertTrue(vendored.is_vendored("./src/src/arp/arp.c"))
        self.assertTrue(vendored.is_vendored("src\\mmgr.h"))
        self.assertFalse(vendored.is_vendored("src/protocore.h"))
        self.assertFalse(vendored.is_vendored("src/ports/esp/esp_format.c"))

    def test_the_source_checks_also_skip_the_ports(self):
        self.assertTrue(vendored.skipped_by_src_checks("./src/ports/esp/esp_format.c"))
        self.assertTrue(vendored.skipped_by_src_checks("src/embed_types.h"))
        self.assertFalse(vendored.skipped_by_src_checks("src/server/server.c"))

    def test_each_directory_ends_with_a_slash_and_each_listed_path_exists(self):
        for path in vendored.DIRS:
            self.assertTrue(path.endswith("/"), path)
            self.assertTrue(os.path.isdir(os.path.join(ROOT, path)), path)
        for path in vendored.FILES:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, path)), path)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
