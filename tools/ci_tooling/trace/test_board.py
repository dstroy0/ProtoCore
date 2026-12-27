#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests of board.py: the sheet of an image, and the lines that a board writes."""

import contextlib
import io
import json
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
SUITE = """static int s_own;
int s_shared = 3;

void setUp(void)
{
}

void test_one(void)
{
}

void test_two(void)
{
}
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
WC stopped 1 7
WC failed 4 1
WC tests 9 2
WC stopped 1 4294967295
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
        flags = [{"flags": ["-DA=64", "-DB"]}, {"flags": ["-DA=512", "-DUNITY_X=1"]}, {"flags": ["-DA=8", "-DC=x"]}, {}]
        found = board.flags_of(flags)
        self.assertEqual(["A=512", "B=1", "C=x", "MAX_CONNS=4"], found[:4])
        self.assertNotIn("UNITY_X=1", found)
        self.assertIn("PROTOCORE_ENABLE_TCP_CLIENT=1", found)

    def test_a_sheet_of_one_bench_and_of_all(self):
        self.assertEqual((0, "1 benches\n"), self.run_it("--sheet", WORK, "core_crc"))
        self.assertIn('"core_crc"', self.read("worst.cmake"))
        self.assertIn("core/crc/main/main.c", self.read("worst.cmake"))
        self.assertIn('{"core_crc", worst_run_core_crc},', self.read("worst_list.h"))
        self.assertIn("#define WORST_BENCHES 1u", self.read("worst_list.h"))
        self.run_it("--sheet", WORK)
        self.assertNotIn("#define WORST_BENCHES 1u", self.read("worst_list.h"))

    def test_a_suite_that_needs_a_part_of_the_host_is_not_there(self):
        envs = {
            "native_a": {"tests": ["a", "e", "c"], "src": ["+<shared/a.c>"]},
            "native_b": {"tests": ["a"], "src": ["+<test/core_setup/hal/host/host_link.c>"]},
            "native_c": {"tests": ["c"]},
            "native_d": {"src": []},
            "native_f": {"tests": ["a"], "base": "env:native_b"},
        }
        self.put("test_matrix.json", json.dumps({"envs": envs}))
        for name, source in (("a", SUITE), ("c", "#include <pthread.h>\n"), ("e", "set_millis(3u);\n")):
            os.makedirs(WORK + "/" + name)
            self.put(name + "/test_it.c", source)
        self.put("a/unity_runner.c", "int main(void);\n")
        with mock.patch.object(board, "TESTS", WORK):
            self.assertEqual(["native_a"], list(board.suites()))
            self.assertEqual((0, "native_a\n"), self.run_it("--suites"))
            self.put("e/test_it.c", SUITE)
            self.assertEqual(["native_a", "native_a_2"], list(board.suites()))
            whole = board.suite_text("native_a", board.files_of("a"))
        self.assertIn("#define test_one test_one_in_native_a\n", whole)
        self.assertIn("#define s_shared s_shared_in_native_a\n", whole)
        self.assertIn("#define setUp setUp_in_native_a\n", whole)
        self.assertNotIn("s_own", whole)
        self.assertIn('#include "%s/a/test_it.c"\n' % WORK, whole)
        self.assertIn("{\n    RUN_TEST(test_one);\n    RUN_TEST(test_two);\n}\n", whole)

    def test_a_test_with_a_condition(self):
        text = "#if A\nvoid test_x(void)\n#ifdef B\n#else\nvoid test_y(void)\n#endif\n#endif\nvoid test_z(void)\n"
        lines = ["#if A", "    RUN_TEST(test_x);", "#endif"]
        lines += ["#if A", "#ifdef B\n#else", "    RUN_TEST(test_y);", "#endif", "#endif", "    RUN_TEST(test_z);"]
        self.assertEqual(lines, board.tests_of(text))

    def test_a_suite_with_a_main_of_its_own(self):
        self.put("own.c", "static void test_x(void)\n{\n}\nint main(void)\n{\n}\n")
        whole = board.suite_text("native_x", [WORK + "/own.c"])
        self.assertIn("#define main main_in_native_x\n", whole)
        self.assertIn("{\n    (void)main();\n}\n", whole)

    def test_a_sheet_with_a_suite(self):
        self.run_it("--sheet", WORK, "core_crc", "native_crc")
        self.assertIn(WORK + "/suite_native_crc.c", self.read("worst.cmake"))
        self.assertIn("core/crc/main/main.c", self.read("worst.cmake"))
        self.assertIn("RUN_TEST(", self.read("suite_native_crc.c"))
        self.assertIn("*suite_native_crc.c.obj(.bss .bss.* COMMON)", self.read("worst_shared.ld"))
        self.assertNotIn("core_crc", self.read("worst_shared.ld"))
        before = os.stat(WORK + "/suite_native_crc.c").st_mtime_ns
        self.run_it("--sheet", WORK, "core_crc", "native_crc")
        self.assertEqual(before, os.stat(WORK + "/suite_native_crc.c").st_mtime_ns)

    def test_each_sheet_has_the_same_switches(self):
        self.run_it("--sheet", WORK, "core_crc")
        first = self.read("worst.cmake").split("WORST_SOURCES")[0]
        self.run_it("--sheet", WORK, "native_crc")
        self.assertEqual(first, self.read("worst.cmake").split("WORST_SOURCES")[0])
        self.assertNotIn("WEBDAV", first)
        self.run_it("--sheet", WORK, "native_webdav_wire")
        self.assertIn("PROTOCORE_ENABLE_WEBDAV=1", self.read("worst.cmake"))

    def test_webdav_takes_a_sheet_of_its_own(self):
        with self.assertRaises(SystemExit):
            self.run_it("--sheet", WORK, "native_webdav_wire", "core_crc")

    def test_the_lines_of_a_board(self):
        found, ended, bad = board.times_of_log(NAMES, LOG)
        self.assertEqual({"run": (2400, "crc"), "walk": (24, "odd")}, found)
        self.assertEqual(["crc", "odd"], ended)
        wrong = [
            "dns: it stopped the board in test 7",
            "dns: test 4 did not pass in run 1",
            "dns: 2 of 9 tests did not pass",
            "dns: it stopped the board",
        ]
        self.assertEqual(wrong + ["odd: 1 functions of 3 came, and 7 had no row"], bad)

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
