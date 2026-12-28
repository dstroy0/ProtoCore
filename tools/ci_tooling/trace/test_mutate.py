#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for mutate: a test that finds a fault counts, one that finds none does not, and the source comes back.

Usage: python tools/ci_tooling/trace/test_mutate.py
"""

import os
import re
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import mutate

ITEM = "src/shared/ip/ip.c:parse_v6"


class Pretend:
    """A build that needs no compiler. A case fails when the source has its function empty."""

    def __init__(self, strong, breaks=False):
        self.strong, self.breaks, self.said = strong, breaks, ""
        self.path = os.path.join(mutate.matrix.ROOT, *ITEM.split(":")[0].split("/"))
        with open(self.path, encoding="utf-8", newline="") as handle:
            self.whole = handle.read()
        self.seen = []

    def changed(self):
        with open(self.path, encoding="utf-8", newline="") as handle:
            text = handle.read()
        if text != self.whole:
            self.seen.append(text)
        return text != self.whole

    def make(self, program):
        return not (self.breaks and self.changed())

    def run(self, program):
        bad = self.changed() and self.strong
        return int(bad), f"a.c:1:test_one:{'FAIL: x' if bad else 'PASS'}\na.c:2:test_two:PASS\n"


def found(build, cases=("suite.test_one",)):
    faults = mutate.Faults(build, {"suite": ["native_suite"]})
    faults.prepare(cases)
    return faults.found(ITEM, set(cases))


class Mutate(unittest.TestCase):
    def test_each_program_is_a_target_of_the_build(self):
        with open(os.path.join(ROOT, "test", "CMakeLists.txt"), encoding="utf-8") as handle:
            targets = set(re.findall(r"(?m)^protocore_env\((\w+)", handle.read()))
        named = {program for programs in mutate.programs().values() for program in programs}
        self.assertTrue(named)
        self.assertEqual(set(), named - targets)

    def test_a_strong_case_finds_the_fault(self):
        build = Pretend(strong=True)
        self.assertEqual({"suite.test_one"}, found(build, ("suite.test_one", "suite.test_two")))
        self.assertTrue(build.seen)
        self.assertFalse(build.changed())

    def test_a_weak_case_does_not(self):
        build = Pretend(strong=False)
        self.assertEqual(set(), found(build))
        self.assertTrue(build.seen)
        self.assertFalse(build.changed())

    def test_a_fault_that_does_not_compile_proves_nothing(self):
        build = Pretend(strong=True, breaks=True)
        self.assertEqual(set(), found(build))
        self.assertFalse(build.changed())

    def test_a_program_that_stops_early(self):
        said = "a.c:1:test_one:PASS\n"
        self.assertEqual({"test_two"}, mutate.failures(said, 139, {"test_one", "test_two"}))
        self.assertEqual(set(), mutate.failures(said, 0, {"test_one", "test_two"}))

    def test_a_program_that_fails_with_no_fault_stops_the_tool(self):
        build = Pretend(strong=True)
        build.run = lambda program: (1, "a.c:1:test_one:FAIL: x\n")
        self.assertRaises(SystemExit, found, build)

    def test_a_function_that_is_not_there_stops_the_tool(self):
        faults = mutate.Faults(Pretend(strong=True), {"suite": ["native_suite"]})
        self.assertRaises(SystemExit, faults.found, "src/shared/ip/ip.c:not_there", {"suite.test_one"})


if __name__ == "__main__":
    unittest.main()
