#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for yank_includes.py, which moves the includes of a header into the files that include it.

Usage: python tools/dev_env/yank_includes_test.py

Each test makes a small tree in build/test_yank_includes/ and points ROOT and MANIFEST of the module at it.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import yank_includes as yi  # noqa: E402

WORK = os.path.join(REPO, "build", "test_yank_includes")

LIB = """#ifndef LIB_H
#define LIB_H
#include "dep.h"
#include <stdint.h>
#include "protocore_config.h"
#if WANT_COND
#include "cond.h"
#endif
#if 0
#include "lib.h"
#endif
int lib;
#endif"""


def write(relative, text):
    path = os.path.join(WORK, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def read(relative):
    with open(os.path.join(WORK, relative), encoding="utf-8") as handle:
        return handle.read()


def tree():
    shutil.rmtree(WORK, ignore_errors=True)
    write("src/a/lib.h", LIB)
    write("src/a/use.c", '#include "a/lib.h"\nint use;\n')
    write("src/a/use2.c", '#include <stdint.h>\n#include "lib.h"\n')
    write("src/a/use3.c", '#include "dep.h"\n#include <stdint.h>\n#include "lib.h"\n')
    write("test/orphan.h", '#ifndef ORPHAN_H\n#define ORPHAN_H\n#include "dep.h"\n#endif\n')
    write("test/bare.h", "int bare;\n")
    write("src/protocore_config.h", '#include "dep.h"\n')
    write("src/notes.txt", '#include "lib.h"\n')
    yi._INDEX = None


@contextlib.contextmanager
def at_work(*argv):
    old = (yi.ROOT, yi.MANIFEST, sys.argv)
    yi.ROOT = WORK
    yi.MANIFEST = os.path.join(WORK, "test", "yanked_includes.json")
    sys.argv = ["yank_includes.py"] + list(argv)
    yi._INDEX = None
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            yield out
    finally:
        yi.ROOT, yi.MANIFEST, sys.argv = old
        yi._INDEX = None


def manifest():
    with open(os.path.join(WORK, "test", "yanked_includes.json"), encoding="utf-8") as handle:
        return json.load(handle)["owed"]


class TheHeader(unittest.TestCase):
    def test_the_guard_is_top_level_and_a_condition_is_not(self):
        lines = LIB.split("\n")
        self.assertEqual([what for _, _, what in yi.header_includes(lines, False)], ['"dep.h"', "<stdint.h>"])
        taken = [what for _, _, what in yi.header_includes(lines, True)]
        self.assertEqual(taken, ['"dep.h"', "<stdint.h>", '"cond.h"', '"lib.h"'])

    def test_an_ifndef_with_no_define_is_a_condition(self):
        lines = ["#ifndef X", '#include "a.h"', "#endif", "#ifndef LAST"]
        self.assertEqual(yi.header_includes(lines, False), [])


class TheTree(unittest.TestCase):
    def setUp(self):
        tree()

    def test_the_index_is_read_once_and_takes_only_quoted_includes(self):
        with at_work():
            first = yi.build_index()
            self.assertIs(yi.build_index(), first)
        self.assertNotIn("stdint.h", first)
        self.assertEqual(len(first["lib.h"]), 4)

    def test_the_consumers_leave_out_the_header_itself(self):
        with at_work():
            found = sorted(yi.rel(path) for path, _, _ in yi.consumers("src/a/lib.h"))
        self.assertEqual(found, ["src/a/use.c", "src/a/use2.c", "src/a/use3.c"])

    def test_a_dry_run_reports_and_writes_nothing(self):
        with at_work("src") as out:
            self.assertEqual(yi.main(), 0)
        said = out.getvalue()
        self.assertIn("dry run over 2 header(s)", said)
        self.assertIn("src/protocore_config.h", said)
        self.assertIn("entry point, left alone", said)
        self.assertIn("-> src/a/use.c", said)
        self.assertIn("DRY RUN, nothing written", said)
        self.assertEqual(read("src/a/lib.h"), LIB)

    def test_go_takes_the_includes_out_and_records_what_each_consumer_owes(self):
        write("test/yanked_includes.json", json.dumps({"owed": {"src/a/use.c": ['"dep.h"']}}))
        with at_work(os.path.join(WORK, "src", "a", "lib.h"), "--go") as out:
            self.assertEqual(yi.main(), 0)
        self.assertNotIn('#include "dep.h"', read("src/a/lib.h"))
        self.assertIn('#include "protocore_config.h"', read("src/a/lib.h"))
        self.assertEqual(manifest(), {"src/a/use.c": ['"dep.h"', "<stdint.h>"], "src/a/use2.c": ['"dep.h"']})
        self.assertIn("1 header(s), 2 include(s) yanked, 2 owed", out.getvalue())
        self.assertIn("build cmake", out.getvalue())

    def test_an_orphan_waits_for_the_orphan_flag(self):
        with at_work("test/orphan.h") as out:
            yi.main()
        self.assertIn("pass --orphan", out.getvalue())
        with at_work("test/orphan.h", "--orphan", "--go") as out:
            yi.main()
        self.assertNotIn("dep.h", read("test/orphan.h"))
        self.assertFalse(os.path.exists(os.path.join(WORK, "test", "yanked_includes.json")))

    def test_a_header_with_no_include_is_skipped_without_a_word(self):
        with at_work("test/bare.h") as out:
            yi.main()
        self.assertNotIn("bare.h", out.getvalue().split("\n", 1)[1])

    def test_a_missing_path_fails(self):
        with at_work("src/none.h"):
            self.assertEqual(yi.main(), 1)

    def test_the_script_runs_as_a_program(self):
        old = sys.argv
        sys.argv = ["yank_includes.py", os.path.join(WORK, "test", "bare.h")]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "yank_includes.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
