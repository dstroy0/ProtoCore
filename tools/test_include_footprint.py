#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for include_footprint.

Usage: python tools/test_include_footprint.py

Each test points the tool at a source tree under build/test_include_footprint/.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, ROOT)

from tools import include_footprint as inf

WORK = os.path.join(ROOT, "build", "test_include_footprint")


@contextlib.contextmanager
def argv(*args):
    old = sys.argv
    sys.argv = ["tool", *args]
    try:
        yield
    finally:
        sys.argv = old


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args)
    return result, out.getvalue(), err.getvalue()


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


TREE = {
    "outside.h": "#include <math.h>\n",
    "src/a.h": "#include <stdint.h>\n#include <math.h>\nuint8_t a(void);\n",
    "src/b.c": (
        '#include "a.h"\n#include "sub/c.h"\n#include "sub/c.h"\n#include "../outside.h"\n#include "absent.h"\n'
        'size_t n = strlen(s); // memcpy(\nconst char *t = "printf(";\nSerial.printf(x);\n'
    ),
    "src/sub/c.h": '#include <Arduino.h>\n#include "c.h"\nvoid f(void) { (void)NULL; delay(1); }\n',
    "src/e.c": "va_list ap; assert(x); time_t t; size_t n; int16_t k;\n",
    "src/d.cpp": "#include <vendor.h>\n",
    "src/notes.txt": "size_t\n",
}
CLEAN = {"src/a.h": "#include <stdint.h>\nuint8_t a(void);\n"}


class InATree(unittest.TestCase):
    tree = TREE

    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel, text in self.tree.items():
            put(os.path.join(self.where, rel), text)
        self.src = Path(self.where, "src").resolve()

    def row(self, report, name):
        return next(r for r in report.values() if r["path"].endswith("/" + name))

    def main(self, *args):
        return said(inf.main, ["--src", str(self.src), *args])


class TheAnalysis(InATree):
    def test_parse_file(self):
        system, project, uses = inf.parse_file(self.src / "b.c")
        self.assertEqual([], system)
        self.assertEqual(["a.h", "sub/c.h", "sub/c.h", "../outside.h", "absent.h"], project)
        self.assertEqual(
            {
                "stddef.h": (("stddef.h", "string.h", "stdio.h", "time.h"), {"size_t"}),
                "string.h": (("string.h",), {"strlen("}),
                "Arduino.h": (("Arduino.h",), {"Serial"}),
            },
            uses,
        )

    def test_the_report_of_each_file(self):
        report = inf.analyze(inf.build_index(self.src), self.src)
        self.assertEqual(5, len(report))
        a, b, c, d, e = (self.row(report, n) for n in ("a.h", "b.c", "c.h", "d.cpp", "e.c"))
        self.assertEqual((["stdint.h"], ["math.h"], []), (a["footprint"], a["unused_system"], a["missing"]))
        self.assertEqual((["Arduino.h", "stddef.h", "string.h"], []), (b["footprint"], b["missing"]))
        self.assertEqual((["Arduino.h", "stddef.h"], [], []), (c["footprint"], c["missing"], c["unused_system"]))
        self.assertEqual(([], ["vendor.h"]), (d["footprint"], d["system_includes"]))
        self.assertEqual(
            [
                {"header": "assert.h", "alt": [], "tokens": ["assert("]},
                {"header": "stdarg.h", "alt": [], "tokens": ["va_list"]},
                {"header": "stddef.h", "alt": ["string.h", "stdio.h", "time.h"], "tokens": ["size_t"]},
                {"header": "stdint.h", "alt": [], "tokens": ["int16_t"]},
                {"header": "time.h", "alt": [], "tokens": ["time_t"]},
            ],
            e["missing"],
        )

    def test_rel(self):
        self.assertEqual("src/a.h", inf.rel(str(self.src / "a.h"), self.src))
        outside = str(Path(ROOT).parent / "x.h")
        self.assertEqual(outside, inf.rel(outside, self.src))


class TheProgram(InATree):
    def test_json(self):
        code, out, _ = self.main("--json")
        self.assertEqual(0, code)
        self.assertEqual(5, len(json.loads(out)))

    def test_issues_and_check(self):
        code, out, _ = self.main("--issues")
        self.assertEqual(1, code)
        self.assertIn("src/a.h\n    unused   math.h\n", out)
        self.assertIn("    MISSING  stddef.h (or string.h, stdio.h, time.h)  <- size_t\n", out)
        self.assertIn("    MISSING  assert.h  <- assert(\n", out)
        self.assertTrue(out.endswith("\n1 file(s) with a missing include, 1 with an unused std include.\n"))
        code, out, _ = self.main("--check")
        self.assertEqual(1, code)
        self.assertNotIn("a.h", out)

    def test_per_file_and_totals(self):
        code, out, _ = self.main("--per-file")
        self.assertEqual(0, code)
        self.assertIn("src/d.cpp\n    footprint : (none)\n    includes  : vendor.h\n", out)
        self.assertIn("src/b.c\n    footprint : Arduino.h, stddef.h, string.h\n    includes  : (none)\n", out)
        self.assertIn("    MISSING   : time.h  <- time_t\n", out)
        self.assertIn("    unused    : math.h\n", out)
        self.assertIn("stddef.h            3         0\n", out)
        self.assertIn("files scanned: 5   missing-include: 1   unused-std-include: 1\n", out)
        self.assertTrue(out.endswith("run with --issues to see the missing includes.\n"))

    def test_a_source_root_that_is_not_there(self):
        code, _, err = said(inf.main, ["--src", os.path.join(self.where, "absent")])
        self.assertEqual(2, code)
        self.assertIn("src root not found:", err)


class TheCleanTree(InATree):
    tree = CLEAN

    def test_no_hint_without_a_gap(self):
        code, out, _ = self.main()
        self.assertEqual(0, code)
        self.assertTrue(out.endswith("files scanned: 1   missing-include: 0   unused-std-include: 0\n"))
        self.assertEqual(
            (0, "\n0 file(s) with a missing include, 0 with an unused std include.\n"), self.main("--check")[:2]
        )


class TheRepo(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--json"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(inf.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
