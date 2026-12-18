#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for strip_comments.py.

Usage: python tools/dev_env/strip_comments_test.py

Each test of main points the tool at a tree under build/strip_comments_test/.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import strip_comments as sc  # noqa: E402

WORK = os.path.join(ROOT, "build", "strip_comments_test")


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


class TheStrip(unittest.TestCase):
    def test_strip(self):
        self.assertEqual("a \"x//y\" '\\'' b \nc\n\nd", sc.strip("a \"x//y\" '\\'' b // note\nc/* one\ntwo */\nd"))
        self.assertEqual('"open', sc.strip('"open'))
        self.assertEqual("a / b \n", sc.strip("a / b /* no close\n"))
        self.assertEqual("x/", sc.strip("x/"))


class TheHeader(unittest.TestCase):
    def test_line_headers(self):
        text = "// Copyright me\n//\n# SPDX-License-Identifier: X\n// other\nint a;\n"
        self.assertEqual(["// Copyright me", "//", "# SPDX-License-Identifier: X"], sc.header_of(text))
        self.assertEqual([], sc.header_of("# define\nint a;\n"))
        self.assertEqual(["// SPDX", "//"], sc.header_of("// SPDX\n//"))

    def test_block_headers(self):
        text = "/* Copyright me\n * SPDX: X\n */\nint a;\n"
        self.assertEqual(["/* Copyright me", " * SPDX: X", " */"], sc.header_of(text))
        self.assertEqual(["/* SPDX */"], sc.header_of("/* SPDX */\n"))
        self.assertEqual([], sc.header_of("/* a note */\nint a;\n"))
        self.assertEqual([], sc.header_of("/* Copyright with no close\nint a;\n"))


class TheRewrite(unittest.TestCase):
    def test_rewrite(self):
        text = "// Copyright me\n\n\nint a; // x\n\n\n\nint b;   \n/* c */"
        self.assertEqual("// Copyright me\nint a;\n\nint b;\n", sc.rewrite(text, True))
        self.assertEqual("int a;\n\nint b;\n", sc.rewrite(text, False))
        self.assertEqual("int a;\n", sc.rewrite("int a;\n", True))


class TheWalk(unittest.TestCase):
    def test_walk(self):
        where = fresh("walk")
        for name in ("a.c", "b.h", "c.txt", "skip_me.c", "out/d.c", "sub/e.h"):
            put(os.path.join(where, name), "")
        lone = os.path.join(where, "c.txt")
        found = [
            os.path.relpath(p, where).replace("\\", "/")
            for p in sc.walk([where, lone], {".c", ".h"}, ["skip_me", "/out"])
        ]
        self.assertEqual(["a.c", "b.h", "sub/e.h", "c.txt"], found)


class TheProgram(unittest.TestCase):
    def test_main(self):
        where = fresh("main")
        a = put(os.path.join(where, "a.c"), "// Copyright me\nint a; // x\n")
        b = put(os.path.join(where, "b.c"), "int b;\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, sc.main([where]))
        self.assertEqual("visited 2, would change 1, lines removed 0\nDRY RUN - pass --go to rewrite\n", out.getvalue())
        self.assertEqual("// Copyright me\nint a; // x\n", read(a))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, sc.main([where, "--go", "--no-header"]))
        self.assertEqual("visited 2, changed 1, lines removed 1\n", out.getvalue())
        self.assertEqual(("int a;\n", "int b;\n"), (read(a), read(b)))

    def test_it_runs_as_main(self):
        where = fresh("as_main")
        put(os.path.join(where, "a.h"), "int a;\n")
        old = sys.argv
        sys.argv = ["strip_comments.py", where, "--ext", ".h"]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
                runpy.run_path(sc.__file__, run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(0, stop.exception.code)
        self.assertTrue(out.getvalue().startswith("visited 1, would change 0"))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
