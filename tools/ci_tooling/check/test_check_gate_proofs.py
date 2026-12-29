#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_gate_proofs: a gate with no proof, a proof of no gate, and a proof that is not there."""

import contextlib
import io
import os
import pathlib
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_gate_proofs as gate_proofs  # noqa: E402

WORK = pathlib.Path(ROOT) / "build" / "test_check_gate_proofs"
TESTS = "def test_a():\n    assert 1\n\n\ndef test_b():\n    pass\n\n\ndef test_d():\n    test_a()\n"


def main_says():
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = gate_proofs.main([])
    return code, out.getvalue()


class TheGates(unittest.TestCase):
    def test_the_modules_of_a_workflow(self):
        text = (
            "run: python3 -m tools.ci_tooling.check.check_libc a.map\n"
            "run: python3 tools/ci_tooling/coverage/cov_gate.py --check\n"
            "add: tools/ci_tooling/coverage/coverage_record.tsv\n"
            "run: python3 -m tools.ci_tooling.check.prove_fuzz\nrun: python3 tools/ci_tooling/trace/test_wcet.py\n"
            "run: python3 -m tools.ci_tooling.generate.gen_dep_graph\n"
        )
        self.assertEqual({"check.a", "check.check_libc", "coverage.cov_gate"}, gate_proofs.gates(["check.a"], [text]))


class TheTable(unittest.TestCase):
    def setUp(self):
        WORK.mkdir(parents=True, exist_ok=True)
        (WORK / "tests.py").write_text(TESTS, encoding="utf-8")

    def test_a_gate_with_no_proof(self):
        with mock.patch.dict(gate_proofs.PROOFS):
            del gate_proofs.PROOFS["check.check_libc"]
            code, text = main_says()
        self.assertEqual(1, code)
        self.assertIn("check.check_libc has no proof", text)

    def test_a_correct_table(self):
        for test in ("test_a", "test_d"):
            self.assertEqual([], gate_proofs.problems({"check.a"}, {"check.a": ("tests.py", test)}, WORK))

    def test_a_row_with_no_gate(self):
        found = gate_proofs.problems(set(), {"check.a": ("tests.py", "test_a")}, WORK)
        self.assertEqual(["check.a is no gate, and its row must go"], found)

    def test_a_proof_that_is_not_there(self):
        for proof, words in (
            (("gone.py", "test_a"), "there is no file gone.py"),
            (("tests.py", "test_c"), "has no test test_c"),
            (("tests.py", "test_b"), "has no test test_b that asserts something"),
        ):
            found = gate_proofs.problems({"check.a"}, {"check.a": proof}, WORK)
            self.assertEqual(1, len(found))
            self.assertIn(words, found[0])

    def test_this_tree(self):
        code, text = main_says()
        self.assertEqual(0, code, text)


if __name__ == "__main__":
    unittest.main()
