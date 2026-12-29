#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for branch_ids: one branch of two programs is one branch, and a branch with no run stays with no run.

The last case runs GCC and gcovr over two programs, where both are there.

Usage: python tools/ci_tooling/coverage/test_branch_ids.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.coverage import branch_ids


def branch(place, count, block):
    return {
        "branchno": place,
        "count": count,
        "fallthrough": False,
        "source_block_id": block,
        "destination_block_id": block + 1,
    }


def runs(branches):
    return [(one["branchno"], one["source_block_id"], one["count"]) for one in branch_ids.of_line(branches)]


class Lines(unittest.TestCase):
    def test_the_block_numbers_go(self):
        self.assertEqual([(0, 2, 3), (1, 2, 0)], runs([branch(0, 3, 7), branch(1, 0, 7)]))
        self.assertEqual(runs([branch(0, 3, 7), branch(1, 0, 7)]), runs([branch(0, 3, 90), branch(1, 0, 90)]))
        self.assertNotIn("destination_block_id", branch_ids.of_line([branch(0, 1, 1)])[0])

    def test_two_files_of_one_program_are_one_form(self):
        line = [branch(0, 1, 7), branch(0, 0, 9), branch(1, 0, 7), branch(1, 0, 9)]
        self.assertEqual([(0, 2, 1), (1, 2, 0)], runs(line))

    def test_a_different_number_of_branches_is_a_different_form(self):
        two, four = runs([branch(n, 1, 5) for n in range(2)]), runs([branch(n, 0, 5) for n in range(4)])
        self.assertFalse({one[:2] for one in two} & {one[:2] for one in four})

    def test_a_branch_with_no_position_gets_its_place(self):
        line = [{"count": 3, "source_block_id": 2, "destination_block_id": 3}, {"count": 0, "source_block_id": 2}]
        self.assertEqual([(0, 3), (1, 0)], [(one["branchno"], one["count"]) for one in branch_ids.of_line(line)])

    def test_a_line_with_no_branch(self):
        self.assertEqual([], branch_ids.of_line([]))


SOURCE = """int f(int a)
{
#ifdef MORE
    if (a > 100)
    {
        a--;
    }
#endif
    return a > 5 ? 1 : 2;
}
"""


def as_new_gcc(path, block):
    """Give the tracefile @p path the form of GCC 14 and later: block numbers from @p block, and no branch numbers."""
    with open(path, encoding="utf-8") as fh:
        trace = json.load(fh)
    for line in trace["files"][0]["lines"]:
        for at, one in enumerate(line["branches"]):
            if "destination_block_id" not in one:
                one.pop("branchno", None)
                one.update(source_block_id=block + line["line_number"], destination_block_id=block + 100 + at)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(trace, fh)


class Programs(unittest.TestCase):
    """The flag MORE puts one more decision above the last line. Each program takes one side of that line."""

    @unittest.skipUnless(shutil.which("gcc") and shutil.which("gcovr"), "needs gcc and gcovr")
    def test_two_programs_take_both_sides(self):
        os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
        folder = tempfile.mkdtemp(dir=os.path.join(ROOT, "build"))
        self.addCleanup(shutil.rmtree, folder, True)
        with open(os.path.join(folder, "f.c"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(SOURCE)

        def run(*words, cwd=folder):
            return subprocess.run(words, cwd=cwd, check=True, capture_output=True, text=True).stdout

        for name, flags, value in (("one", [], "9"), ("two", ["-DMORE"], "1")):
            os.makedirs(os.path.join(folder, name))
            with open(os.path.join(folder, name, "main.c"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write("int f(int a);\nint main(void)\n{\n    return f(%s) == 0;\n}\n" % value)
            run("gcc", "-O0", "--coverage", *flags, "-c", "f.c", "-o", name + "/f.o")
            run("gcc", "--coverage", name + "/main.c", name + "/f.o", "-o", name + "/run")
            run(os.path.join(folder, name, "run"))
            run("gcovr", "--root", ".", "--filter", "f.c", "--json", name + ".json", name)

        def last_line():
            run(
                "gcovr",
                "--root",
                ".",
                "--add-tracefile",
                "one.json",
                "--add-tracefile",
                "two.json",
                "--json",
                "all.json",
            )
            with open(os.path.join(folder, "all.json"), encoding="utf-8") as fh:
                lines = json.load(fh)["files"][0]["lines"]
            return [one["count"] for line in lines if line["line_number"] == 9 for one in line["branches"]]

        for name, block in (("one", 0), ("two", 7)):
            as_new_gcc(os.path.join(folder, name + ".json"), block)
        self.assertIn(0, last_line())
        for name in ("one", "two"):
            branch_ids.stable(os.path.join(folder, name + ".json"))
        self.assertEqual(2, len(last_line()))
        self.assertNotIn(0, last_line())


if __name__ == "__main__":
    unittest.main()
