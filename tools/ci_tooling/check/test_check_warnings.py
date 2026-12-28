#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_warnings: each compiler names a planted defect, and a correct source gives no warning.

Usage: python tools/ci_tooling/check/test_check_warnings.py
"""

import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_warnings

HEAD = '#include "dep.h"\nunsigned planted(unsigned char *at, int count);\n'
GOOD = "unsigned planted(unsigned char *at, int count)\n{\n    return count > 0 ? at[0] : 0u;\n}\n"
BAD = {
    "unused-variable": "unsigned planted(unsigned char *at, int count)\n{\n    int left;\n    return count > 0 ? at[0] : 0u;\n}\n",
    "shadow": "static int kept = 1;\nunsigned planted(unsigned char *at, int count)\n{\n"
    "    const unsigned kept = at[0];\n    return count > 0 ? kept : 0u;\n}\nint other(void);\n"
    "int other(void)\n{\n    return kept;\n}\n",
    "sign-conversion": "unsigned planted(unsigned char *at, int count)\n{\n    return at[0] ? (unsigned)at[0] : count;\n}\n",
    "undef": "#if NOT_THERE\n#endif\n" + GOOD,
    "pedantic": "unsigned planted(unsigned char *at, int)\n{\n    return at[0];\n}\n",
}
COMPILERS = [one for one in check_warnings.COMPILERS if shutil.which(one)]


class Words(unittest.TestCase):
    def test_the_words_of_a_check(self):
        words = [
            "gcc-13",
            "-g",
            "-w",
            "-O2",
            "-flto",
            "-I/tree/src",
            "-I/tree/src/../deps/MMgr/src",
            "-DA=1",
            "-c",
            "a.c",
        ]
        self.assertEqual(
            ["clang", "-I/tree/src", "-isystem", "/tree/src/../deps/MMgr/src", "-DA=1", "-c", "a.c"],
            check_warnings.words_for(words, "clang")[:7],
        )
        self.assertIn("-Wshadow", check_warnings.words_for(words, "clang"))

    def test_the_places(self):
        text = (
            "/tree/src/../src/a.c:3:4: warning: one [-Wx]\n/tree/deps/b.h:1:1: warning: two [-Wx]\n"
            "/tree/deps/b.h:2:1: error: three\nIn file included from /tree/src/a.c:1:\n"
        )
        self.assertEqual(
            {("src/a.c", 3, "warning: one [-Wx]"), ("deps/b.h", 2, "error: three")},
            {(path, line, text) for path, line, text in check_warnings.places_in(text, "/tree")},
        )


@unittest.skipUnless(len(COMPILERS) == len(check_warnings.COMPILERS), "a compiler of the check is not here")
class Compilers(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(dir=os.path.join(ROOT, "build"))
        os.makedirs(os.path.join(self.root, "src"))
        os.makedirs(os.path.join(self.root, "deps", "one"))
        with open(os.path.join(self.root, "deps", "one", "dep.h"), "w", encoding="utf-8") as handle:
            handle.write("#if ALSO_NOT_THERE\n#endif\n")

    def tearDown(self):
        shutil.rmtree(self.root)

    def found(self, text, compiler):
        path = os.path.join(self.root, "src", "a.c")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(HEAD + text)
        words = [compiler, "-std=c11", "-I" + os.path.join(self.root, "deps", "one"), "-c", path]
        return check_warnings.check_one(self.root, (compiler, ("src/a.c", "", words, self.root)))

    def test_a_correct_source(self):
        for compiler in COMPILERS:
            self.assertEqual(set(), self.found(GOOD, compiler))

    def test_each_planted_defect(self):
        for compiler in COMPILERS:
            for name, text in BAD.items():
                with self.subTest(compiler=compiler, name=name):
                    self.assertTrue(self.found(text, compiler))

    def test_a_source_that_does_not_compile(self):
        for compiler in COMPILERS:
            self.assertTrue(any("error" in one[2] for one in self.found("int broken(\n", compiler)))


if __name__ == "__main__":
    unittest.main()
