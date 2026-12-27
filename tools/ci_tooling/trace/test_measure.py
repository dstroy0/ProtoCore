#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for measure.py.

python tools/ci_tooling/trace/test_measure.py
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import measure, wcet  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_measure").replace(os.sep, "/")
NAMES = """0000000000001000 T __executable_start
0000000000001010 T run
0000000000001020 t test_run
0000000000001030 T walk.constprop.0
0000000000001040 D data
"""
TABLE = "entry\tceiling of each loop\tworst case\tinstructions at the default sizes\nsrc/a.c:run\tno loop\t4\t4\nsrc/a.c:gone\tno loop\t4\t4\n"
PROGRAM = """#include <time.h>
static volatile int s_sum;
static void small(int value)
{
    s_sum += value;
}
void many(void);
void many(void)
{
    for (int turn = 0; turn < 1000000; turn++)
    {
        small(turn);
    }
}
void spend(void);
void spend(void)
{
    const struct timespec rest = {0, 3000000};
    nanosleep(&rest, 0);
}
static void test_it(void)
{
    spend();
    many();
}
int main(void)
{
    test_it();
    return 0;
}
"""


class Measure(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)
        self.put("wcet.tsv", TABLE)
        self.put("programs.txt", "env/one\nenv/two\n")
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(wcet, "TABLE", WORK + "/wcet.tsv"))

    def put(self, name, text):
        with open(WORK + "/" + name, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def read(self, name):
        with open(WORK + "/" + name, encoding="utf-8") as handle:
            return handle.read()

    def one(self, other=0, code=0):
        """measure_one with a program that writes its times."""
        rows = ((0x10, 2500, 0x20, 0), (0x30, 40, 0, 0x20), (0x99, 7, 0, 0))
        whole = measure.HEAD.pack(3, other, 100, 0) + b"".join(measure.ROW.pack(*row) for row in rows)

        def run(words, cwd=None, **_):
            if words[0] == "nm":
                return types.SimpleNamespace(stdout=NAMES.replace("\n", "\r\n").encode())
            with open(os.path.join(cwd, "wcet.sheet"), "rb") as sheet:
                depth = measure.HEAD.unpack(sheet.read())[3]
            most = measure.HEAD.pack(0, 0, 100, depth) if depth else whole
            with open(os.path.join(cwd, "wcet.most"), "wb") as out:
                out.write(most)
            return types.SimpleNamespace(returncode=code)

        with mock.patch.object(measure.subprocess, "run", side_effect=run):
            return measure.measure_one(WORK, "env/one")

    def test_the_times_of_one_program(self):
        label, found, step, why = self.one()
        self.assertEqual(("one", 100, ""), (label, step, why))
        self.assertEqual({"run": (2500, "test_run"), "walk": (40, "test_run")}, found)

    def test_a_program_that_gives_no_time(self):
        self.assertEqual("its calls are not the same in each run", self.one(other=1)[3])
        self.assertEqual("the program ends with 3", self.one(code=3)[3])
        slow = subprocess.TimeoutExpired("one", 10)
        for error, words in ((slow, "a run takes more than"), (OSError("no file"), "no file")):
            with (
                mock.patch.object(measure, "names_of", return_value={}),
                mock.patch.object(measure.subprocess, "run", side_effect=error),
            ):
                self.assertIn(words, measure.measure_one(WORK, "env/one")[3])

    def test_a_time_as_text(self):
        shown = [measure.shown(took, 100) for took in (0, 100, 101, 2500, 3e6, 2e9)]
        self.assertEqual(["below 100 ns", "below 100 ns", "101 ns", "2.5 us", "3 ms", "2 s"], shown)

    def run_it(self, *words):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = measure.main(list(words) + ["--out", WORK + "/out"])
        return code, out.getvalue()

    def test_the_worst_of_all_programs_goes_into_the_table(self):
        answers = {
            "one": ("one", {"run": (2500, "test_a")}, 100, ""),
            "two": ("two", {"run": (9000, "test_b")}, 100, ""),
        }
        with mock.patch.object(measure, "measure_one", side_effect=lambda out, path: answers[os.path.basename(path)]):
            code, text = self.run_it("build", WORK + "/programs.txt", "--write")
        self.assertEqual(0, code)
        self.assertIn("1 of 2 entries have a time", text)
        self.assertIn("src/a.c:run\tno loop\t4\t4\t9 us in two.test_b\tnone\n", self.read("wcet.tsv"))
        self.assertIn("src/a.c:gone\tno loop\t4\t4\tnone\tnone\n", self.read("wcet.tsv"))
        self.assertEqual({"run": "9 us in two.test_b"}, wcet.times_of(self.read("wcet.tsv")))
        self.assertEqual(self.read("wcet.tsv"), wcet.with_times(self.read("wcet.tsv"), {"run": "9 us in two.test_b"}))

    def test_no_program_with_a_time(self):
        with mock.patch.object(measure, "measure_one", return_value=("one", {}, 0, "no time")):
            code, text = self.run_it("build", WORK + "/programs.txt")
        self.assertEqual(1, code)
        self.assertIn("one: no time", text)
        self.assertEqual(TABLE, self.read("wcet.tsv"))

    def test_the_words_of_the_command(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_it()
        with mock.patch.object(measure.subprocess, "run"):
            code, text = self.run_it("--prepare", WORK + "/hooks")
        self.assertEqual(0, code)
        self.assertIn("-finstrument-functions", text)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc") and shutil.which("nm"), "needs GCC on Linux")
    def test_a_real_program(self):
        flags = measure.prepare(WORK)
        hooks = flags.split('"')[3]
        self.put("sleep.c", PROGRAM)
        words = ["gcc", "-O1", "-finstrument-functions", WORK + "/sleep.c", hooks, "-o", WORK + "/sleep"]
        subprocess.run(words, check=True)
        _, found, step, why = measure.measure_one(WORK + "/out", WORK + "/sleep")
        self.assertEqual("", why)
        self.assertGreater(step, 0)
        self.assertEqual("test_it", found["spend"][1])
        self.assertTrue(3e6 <= found["spend"][0] < 3e8, found)
        # A million calls inside a function must not make its time long: with no hook it takes some milliseconds.
        self.assertLess(found["many"][0], 2e7)


if __name__ == "__main__":
    unittest.main()
