#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for split_modules, which gives each .c and .h pair its own directory.
#
#   Usage:  python tools/ci_tooling/build/test_split_modules.py
#
# Each test makes a small tree under build/test_split_modules/ and points ROOT and SRC of the module at it. The
# tracked files do not change.

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import split_modules as sm

WORK = os.path.join(ROOT, "build", "test_split_modules")


def write(relative, text, binary=False):
    path = os.path.join(WORK, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8", "newline": "\n"})) as handle:
        handle.write(text)


def read(relative):
    with open(os.path.join(WORK, relative), encoding="utf-8") as handle:
        return handle.read()


def tree():
    """Two pairs in src/d, one lone pair in src/lone, and files that name them."""
    shutil.rmtree(WORK, ignore_errors=True)
    write("src/d/alpha.c", '#include "alpha.h"\n#include "beta.h"\n')
    write("src/d/alpha.h", "\n")
    write("src/d/beta.c", '#include "d/beta.h"\n#include "missing.h"\n')
    write("src/d/beta.h", "\n")
    write("src/d/child/use.c", '#include "../alpha.h"\n')
    write("src/lone/lone.c", '#include "lone.h"\n')
    write("src/lone/lone.h", "\n")
    write("platformio.ini", "build_src_filter = +<d/alpha.c> -<../src/d/beta.c> +<nothing.c>\n")
    write("notes.md", '#include "d/alpha.h" but no filter <d/alpha.c>\n')
    write("image.png", "not scanned\n")
    write("build/skipped.c", '#include "d/alpha.h"\n')
    write("bad.c", b"\xff\xfe\xfa", binary=True)


@contextlib.contextmanager
def at_work(*argv):
    old = (sm.ROOT, sm.SRC, sys.argv)
    sm.ROOT, sm.SRC = WORK, os.path.join(WORK, "src")
    sys.argv = ["split_modules.py"] + list(argv)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            yield out
    finally:
        sm.ROOT, sm.SRC, sys.argv = old


class ThePlan(unittest.TestCase):
    def setUp(self):
        tree()

    def test_only_a_directory_with_two_pairs_moves(self):
        with at_work():
            pairs = sm.plan()
        moved = sorted(sm.rel(old, WORK) for old in pairs)
        self.assertEqual(moved, ["src/d/alpha", "src/d/beta"])

    def test_the_list_names_each_pair(self):
        with at_work("--list") as out:
            sm.main()
        said = out.getvalue()
        self.assertIn("src/d/alpha.c", said)
        self.assertIn("2 pair(s) in 1 directory(ies)", said)

    def test_a_dry_run_counts_and_writes_nothing(self):
        with at_work() as out:
            sm.main()
        said = out.getvalue()
        self.assertIn("DRY RUN: 2 pair(s) move, 7 reference(s) in 5 file(s)", said)
        self.assertIn("nothing written", said)
        self.assertEqual(read("src/d/alpha.c"), '#include "alpha.h"\n#include "beta.h"\n')

    def test_go_moves_each_pair_and_rewrites_each_reference(self):
        with at_work("--go") as out:
            sm.main()
        self.assertIn("moved 2 pair(s)", out.getvalue())
        self.assertEqual(read("src/d/alpha/alpha.c"), '#include "d/alpha/alpha.h"\n#include "d/beta/beta.h"\n')
        self.assertEqual(read("src/d/beta/beta.c"), '#include "d/beta/beta.h"\n#include "missing.h"\n')
        self.assertEqual(read("src/d/child/use.c"), '#include "d/alpha/alpha.h"\n')
        self.assertEqual(
            read("platformio.ini"), "build_src_filter = +<d/alpha/alpha.c> -<d/beta/beta.c> +<nothing.c>\n"
        )
        self.assertEqual(read("notes.md"), '#include "d/alpha/alpha.h" but no filter <d/alpha.c>\n')
        self.assertEqual(read("build/skipped.c"), '#include "d/alpha.h"\n')
        self.assertTrue(os.path.isfile(os.path.join(WORK, "src/lone/lone.c")))

    def test_go_skips_a_pair_file_that_is_gone(self):
        os.remove(os.path.join(WORK, "src/d/beta.h"))
        write("src/d/gamma.c", "\n")
        write("src/d/gamma.h", "\n")
        with at_work("--go"):
            pairs = sm.plan()
            os.remove(os.path.join(WORK, "src/d/gamma.h"))
            sm.main.__globals__["plan"] = lambda: pairs
            try:
                sm.main()
            finally:
                sm.main.__globals__["plan"] = ThePlan.real_plan
        self.assertTrue(os.path.isfile(os.path.join(WORK, "src/d/gamma/gamma.c")))
        self.assertFalse(os.path.exists(os.path.join(WORK, "src/d/gamma/gamma.h")))

    def test_a_tree_with_no_shared_directory_has_nothing_to_move(self):
        shutil.rmtree(os.path.join(WORK, "src/d"))
        with at_work() as out:
            sm.main()
        self.assertIn("already has its own directory", out.getvalue())

    def test_the_script_runs_as_a_program(self):
        old = (sys.argv, sys.path[:])
        sys.argv = ["split_modules.py", "--list"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "split_modules.py"), run_name="__main__")
        finally:
            sys.argv, sys.path[:] = old
        self.assertIsNone(stop.exception.code)

    def test_an_import_does_not_run_the_script(self):
        loaded = runpy.run_path(os.path.join(HERE, "split_modules.py"), run_name="split_modules")
        self.assertIn("main", loaded)


ThePlan.real_plan = sm.plan


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
