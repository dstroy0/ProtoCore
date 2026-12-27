#!/usr/bin/env python3
"""Tests of check_feature_needs.py."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))

from tools.ci_tooling.check import check_feature_needs as needs  # noqa: E402

FILES = {"src/a.c": "#if PROTOCORE_ENABLE_A", "src/b.c": "#if PROTOCORE_ENABLE_B"}
SAYS = 'x.h:1:2: error: #error "ProtoCore: PROTOCORE_ENABLE_A requires %s"'


class Check(unittest.TestCase):
    def test_a_feature_with_no_need(self):
        self.assertEqual(([], []), needs.check("PROTOCORE_ENABLE_A", FILES, lambda flags, path: []))

    def test_a_feature_that_does_not_say_what_it_needs(self):
        wrong, got = needs.check("PROTOCORE_ENABLE_A", FILES, lambda flags, path: ["a.c:1:1: error: 'Json' undeclared"])
        self.assertEqual((["a.c:1:1: error: 'Json' undeclared"], []), (wrong, got))

    def test_the_check_goes_on_with_the_feature_of_the_message(self):
        def errors(flags, path):
            self.assertEqual("src/a.c", path)
            if "PROTOCORE_ENABLE_C" not in flags:
                return [SAYS % "PROTOCORE_ENABLE_C"]
            return ["a.c:9:1: error: 'Wal' undeclared"]

        wrong, got = needs.check("PROTOCORE_ENABLE_A", FILES, errors)
        self.assertEqual((["a.c:9:1: error: 'Wal' undeclared"], ["PROTOCORE_ENABLE_C"]), (wrong, got))

    def test_one_of_two_features_is_enough(self):
        def errors(flags, _path):
            return [] if len(flags) > 1 else [SAYS % "PROTOCORE_ENABLE_C or PROTOCORE_ENABLE_D"]

        self.assertEqual(([], ["PROTOCORE_ENABLE_C"]), needs.check("PROTOCORE_ENABLE_A", FILES, errors))

    def test_a_message_that_stays_is_an_answer(self):
        said = 'x.c:1:1: error: static assertion failed: "set PROTOCORE_ENABLE_A with a user table"'
        self.assertEqual(([], []), needs.check("PROTOCORE_ENABLE_A", FILES, lambda flags, path: [said]))

    def test_the_sources_and_the_features_of_a_tree(self):
        with tempfile.TemporaryDirectory() as root:
            for path, text in (
                ("src/core/a.c", "A"),
                ("src/core/a.h", "#ifndef PROTOCORE_ENABLE_A\n#define PROTOCORE_ENABLE_A 0\n#endif\n"),
                ("src/ports/esp/b.c", "B"),
                ("src/ports/host/c.c", "C"),
            ):
                os.makedirs(os.path.join(root, os.path.dirname(path)), exist_ok=True)
                with open(os.path.join(root, path), "w", encoding="utf-8") as f:
                    f.write(text)
            self.assertEqual({"src/core/a.c": "A", "src/ports/host/c.c": "C"}, needs.sources(root))
            self.assertEqual(["PROTOCORE_ENABLE_A"], needs.features(root))

    def test_the_compiler(self):
        done = mock.Mock(returncode=1, stderr="In file x\na.c:1:1: error: no\nnote")
        with mock.patch.object(needs.subprocess, "run", return_value=done) as run:
            self.assertEqual(["a.c:1:1: error: no"], needs.compile_errors(["PROTOCORE_ENABLE_A"], "src/a.c"))
        self.assertIn("-DPROTOCORE_ENABLE_A=1", run.call_args[0][0])
        done.returncode = 0
        with mock.patch.object(needs.subprocess, "run", return_value=done):
            self.assertEqual([], needs.compile_errors(["PROTOCORE_ENABLE_A"], "src/a.c"))

    def test_the_program(self):
        for answer, code in ((([], []), 0), ((["a.c:1:1: error: no"], ["PROTOCORE_ENABLE_C"]), 1)):
            out = io.StringIO()
            with mock.patch.object(needs, "check", return_value=answer), contextlib.redirect_stdout(out):
                self.assertEqual(code, needs.main(["PROTOCORE_ENABLE_A"]))
            self.assertIn("1 features, and %d do not say what they need" % code, out.getvalue())
        self.assertIn("PROTOCORE_ENABLE_A + PROTOCORE_ENABLE_C does not say", out.getvalue())


if __name__ == "__main__":
    unittest.main()
