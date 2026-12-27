#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for turns.py. The proof with a real test program is in .github/workflows/traceability.yml.

python tools/ci_tooling/trace/test_turns.py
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

from tools.ci_tooling.trace import turns, wcet  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_turns").replace(os.sep, "/")
SOURCE = """int run(const int *row, int count)
{
    int sum = 0; // for (;;) in a comment
    for (int i = 0; i < count; i++)
    {
        sum += row[i];
    }
    while (sum > 4)
    {
        sum--;
    }
    do
    {
        sum++;
    } while (sum < 2);
    for (int i = 0, n = sum; i < n; i++)
    {
        sum--;
    }
    return sum;
}
"""


class Turns(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        self.put("copy/src/a.c", SOURCE)
        self.put("copy/src/b.h", "int x;\n")
        self.put("copy/src/c.txt", "for\n")
        self.put("ceilings.txt", "[loop]\nsrc/a.c:run:2 most=(sum + 1) the reason\n")
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(wcet, "REGISTER", WORK + "/ceilings.txt"))

    def put(self, name, text):
        os.makedirs(os.path.dirname(WORK + "/" + name), exist_ok=True)
        with open(WORK + "/" + name, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def run_it(self, *words):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = turns.main(list(words))
        return code, out.getvalue()

    def test_each_loop_with_a_ceiling_gets_a_counter(self):
        code, text = self.run_it(WORK + "/copy")
        self.assertEqual(0, code, text)
        self.assertIn("no counter: src/a.c:run:4", text)
        self.assertIn("2 loops with a counter, 1 with none", text)
        with open(WORK + "/copy/src/a.c", encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        self.assertIn("WCET_LOOP(1, count) for (int i = 0;", lines[3])
        self.assertIn('{ WCET_TURN(1, "WCET src/a.c:run:1 has more turns than its ceiling\\n")', lines[4])
        self.assertIn("WCET_LOOP(2, (sum + 1)) while", lines[7])
        self.assertEqual(len(SOURCE.split("\n")), len(lines))

    def test_the_proof_makes_one_ceiling_too_small(self):
        with mock.patch.object(turns, "PLANT", "src/a.c:run:1"):
            self.run_it(WORK + "/copy", "--prove")
        with open(WORK + "/copy/src/a.c", encoding="utf-8") as handle:
            self.assertIn("WCET_LOOP(1, 0) for", handle.read())

    def test_a_ceiling_of_no_loop(self):
        self.put("ceilings.txt", "[loop]\nsrc/a.c:gone:1 4 the reason\n")
        code, text = self.run_it(WORK + "/copy")
        self.assertEqual(1, code)
        self.assertIn("no loop: src/a.c:gone:1", text)

    def test_the_tree_itself_and_no_copy(self):
        self.assertEqual(1, self.run_it(ROOT)[0])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_it()

    def test_the_runs(self):
        self.put("programs.txt", "good\nover\nbad\nmute\nslow\n")
        results = {
            "good": (0, b"OK\n"), "over": (-4, b"x\nWCET src/a.c:run:1 has more turns than its ceiling of 4\n"),
            "bad": (1, b"a\nFAIL\n"), "mute": (1, b""),
        }  # fmt: skip

        def run(words, **_):
            name = os.path.basename(words[0])
            if name == "slow":
                raise subprocess.TimeoutExpired(name, 300)
            return types.SimpleNamespace(returncode=results[name][0], stdout=results[name][1])

        with mock.patch.object(turns.subprocess, "run", side_effect=run):
            code, text = self.run_it("--run", WORK, WORK + "/programs.txt")
        self.assertEqual(1, code)
        for part in ("over: WCET src/a.c:run:1", "bad: FAIL", "mute: no output", "slow: ", "5 programs", "4 wrong"):
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
