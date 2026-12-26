#!/usr/bin/env python3
# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_libc.

Usage: python tools/ci_tooling/check/test_check_libc.py
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_libc as cl

WORK = os.path.join(ROOT, "build", "test_check_libc")
HEAD = "Archive member included\n\n/lib/libc.a(libc_a-strlcat.o)\n                              x.o (strlcat)\n\n"
START = "Linker script and memory map\n\n"
OURS = " .text.a        0x400d0020       0x10 /tmp/libProtoCore.a(ssh.c.o)\n"
GONE = " .text.strlcat  0x00000000       0x5a /lib/libc.a(libc_a-strlcat.o)\n"
SHORT = " .text.strdup   0x400d1000       0x15 /lib/libc.a(libc_a-strdup.o)\n"
LONG = " .text._tzset_unlocked_r\n                0x400d2000      0x479 C:\\tools\\lib\\libc.a(libc_a-tzset_r.o)\n"
SHARED = " COMMON         0x3ffb0000        0x4 /lib/libstdc++.a(eh_globals.o)\n"
DEBUG = " .debug_info    0x00001234      0x100 /lib/libc.a(libc_a-strdup.o)\n"


def said(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = cl.main(argv)
    return status, out.getvalue(), err.getvalue()


class TheMapOfAnImage(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)

    def write(self, name, text):
        path = os.path.join(WORK, name)
        with open(path, "w", encoding="utf-8") as target:
            target.write(text)
        return path

    def test_an_image_with_no_libc_passes(self):
        path = self.write("a.map", HEAD + START + OURS + GONE + DEBUG)
        self.assertEqual(said([path])[0], 0)

    def test_one_byte_of_libc_fails(self):
        status, _, err = said([self.write("a.map", HEAD + START + OURS + SHORT)])
        self.assertEqual(status, 1)
        self.assertIn("has 21 bytes", err)
        self.assertIn("libc(libc_a-strdup.o) .text.strdup", err)

    def test_a_long_name_and_a_common_block_count(self):
        status, _, err = said([self.write("a.map", HEAD + START + LONG + SHARED)])
        self.assertEqual(status, 1)
        self.assertIn("has %d bytes" % (0x479 + 4), err)
        self.assertIn("libc(libc_a-tzset_r.o) .text._tzset_unlocked_r", err)
        self.assertIn("libstdc++(eh_globals.o) COMMON", err)

    def test_each_banned_library_counts(self):
        for name in ("libc", "libc_nano", "libm", "libstdc++", "libsupc++", "libwpa_supplicant", "libmbedcrypto"):
            line = " .text.x        0x400d1000       0x15 /lib/%s.a(x.o)\n" % name
            self.assertEqual(said([self.write("a.map", START + line)])[0], 1, name)

    def test_a_library_with_a_similar_name_passes(self):
        line = " .text.x        0x400d1000       0x15 /lib/libcoexist.a(x.o)\n"
        self.assertEqual(said([self.write("a.map", START + line)])[0], 0)

    def test_a_directory_stands_for_each_map(self):
        self.write("a.map", START + OURS)
        self.write("b.map", START + SHORT)
        self.write("c.txt", START + SHORT)
        status, out, err = said([WORK])
        self.assertEqual(status, 1)
        self.assertIn("a.map has no byte", out)
        self.assertNotIn("c.txt", err)

    def test_no_map_fails(self):
        self.assertEqual(said([])[0], 1)
        self.assertEqual(said([WORK])[0], 1)
        self.assertEqual(said([self.write("a.map", "not a map\n")])[0], 1)

    def test_it_runs_as_a_program(self):
        path = self.write("a.map", START + OURS)
        old = sys.argv
        sys.argv = ["check_libc.py", path]
        try:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as end:
                runpy.run_path(os.path.join(HERE, "check_libc.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(end.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
