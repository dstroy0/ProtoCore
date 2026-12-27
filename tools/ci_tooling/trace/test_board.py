#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests of board.py: the sheet of an image, and the lines that a board writes."""

import contextlib
import io
import os
import shutil
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import board, wcet  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_board").replace("\\", "/")
TABLE = """entry\tceiling of each loop\tworst case\tinstructions at the default sizes\tworst time seen
src/a.c:run\tno loop\t4\t4\t9 us in two.test_b
src/a.c:gone\tno loop\t4\t4\tnone
"""
NAMES = {16: "run", 32: "walk"}
LOG = """boot sizeWC proof 24900 24000
WC crc 0 2
WC f 16 2400
WC f 16 1200
WC f 99 5
WC end 2 0
WC dns 1 2
WC f 16 4800
WC stopped 1 0
WC odd 1 2
WC f 32 24
WC end 3 7
WC done 2 0
"""


class Board(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)
        self.put("wcet.tsv", TABLE)
        self.put("log.txt", LOG)
        patch = mock.patch.object(wcet, "TABLE", WORK + "/wcet.tsv")
        patch.start()
        self.addCleanup(patch.stop)

    def put(self, name, text):
        with open(WORK + "/" + name, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def read(self, name):
        with open(WORK + "/" + name, encoding="utf-8") as handle:
            return handle.read()

    def run_it(self, *words):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = board.main(list(words))
        return code, out.getvalue()

    def test_the_larger_of_two_numbers_stays(self):
        flags = [{"flags": ["-DA=64", "-DB"]}, {"flags": ["-DA=512"]}, {"flags": ["-DA=8", "-DC=x"]}]
        found = board.flags_of(flags)
        self.assertEqual(["A=512", "B=1", "C=x", "MAX_CONNS=4"], found[:4])
        self.assertIn("PROTOCORE_ENABLE_TCP_CLIENT=1", found)

    def test_a_sheet_of_one_bench_and_of_all(self):
        self.assertEqual((0, "1 benches\n"), self.run_it("--sheet", WORK, "core_crc"))
        self.assertIn('"core_crc"', self.read("worst.cmake"))
        self.assertIn("core/crc/main/main.c", self.read("worst.cmake"))
        self.assertIn('{"core_crc", worst_run_core_crc},', self.read("worst_list.h"))
        self.assertIn("#define WORST_BENCHES 1u", self.read("worst_list.h"))
        self.run_it("--sheet", WORK)
        self.assertNotIn("#define WORST_BENCHES 1u", self.read("worst_list.h"))

    def test_the_lines_of_a_board(self):
        found, ended, bad = board.times_of_log(NAMES, LOG)
        self.assertEqual({"run": (2400, "crc"), "walk": (24, "odd")}, found)
        self.assertEqual(["crc", "odd"], ended)
        self.assertEqual(["dns: it stopped the board", "odd: 1 functions of 3 came, and 7 had no row"], bad)

    def test_a_board_whose_clock_is_wrong(self):
        for text in (LOG.replace("24900", "30000"), LOG.replace("24900", "200"), LOG.replace("proof", "other")):
            found, _, bad = board.times_of_log(NAMES, text)
            self.assertEqual({}, found)
            self.assertEqual("the board did not prove its clock", bad[-1])

    def test_the_longest_of_the_logs_goes_into_the_table(self):
        self.put("more.txt", "WC proof 24000 24000\nWC wave 0 1\nWC f 16 7200\nWC end 1 0\n")
        logs = ("one.elf", WORK + "/log.txt", "two.elf", WORK + "/more.txt")
        with mock.patch.object(board.measure, "names_of", return_value=NAMES):
            self.assertEqual(0, self.run_it(*logs)[0])
            self.assertEqual(TABLE, self.read("wcet.tsv"))
            code, text = self.run_it(*logs, "--write")
        self.assertEqual(0, code)
        self.assertIn("3 benches. 1 of 2 entries have a time", text)
        self.assertIn("src/a.c:run\tno loop\t4\t4\t9 us in two.test_b\t30 us in wave\n", self.read("wcet.tsv"))
        self.assertIn("src/a.c:gone\tno loop\t4\t4\tnone\tnone\n", self.read("wcet.tsv"))

    def test_a_log_with_no_time(self):
        self.put("empty.txt", "boot\n")
        with mock.patch.object(board.measure, "names_of", return_value=NAMES):
            self.assertEqual(1, self.run_it("one.elf", WORK + "/empty.txt")[0])

    def test_a_program_with_no_log(self):
        for words in ((), ("one.elf",)):
            with self.assertRaises(SystemExit):
                self.run_it(*words)


if __name__ == "__main__":
    unittest.main()
