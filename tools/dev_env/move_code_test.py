"""Tests for move_code.py, which moves line ranges from one source file into another.

Usage: python tools/dev_env/move_code_test.py

Each test writes its files in build/test_move_code/.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import move_code  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_move_code")
SOURCE = "one\ntwo\nthree\nfour\nfive\n"
TARGET = "head\n\n// note\nanchor\ntail\n"


def write(name, text):
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return path


def read(name):
    with open(os.path.join(WORK, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def run(*argv):
    old = sys.argv
    sys.argv = ["move_code.py"] + list(argv)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            try:
                result = move_code.main()
            except SystemExit as stop:
                result = stop.code
    finally:
        sys.argv = old
    return result, out.getvalue()


class TheMove(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)
        self.src = write("a.c", SOURCE)
        self.dst = write("b.c", TARGET)

    def test_append_moves_the_ranges_in_flag_order(self):
        result, out = run("--src", self.src, "--dst", self.dst, "--range", "4-4", "--range", "1-2", "--append")
        self.assertEqual(result, 0)
        self.assertEqual(read("a.c"), "three\nfive\n")
        self.assertEqual(read("b.c"), TARGET + "\nfour\none\ntwo\n")
        self.assertIn("moving 3 lines in 2 span(s)", out)

    def test_anchor_before_and_after(self):
        self.assertEqual(
            run("--src", self.src, "--dst", self.dst, "--range", "1-1", "--anchor-before", "^anchor")[0], 0
        )
        self.assertEqual(read("b.c"), "head\n\n// note\none\n\nanchor\ntail\n")
        self.assertEqual(run("--src", self.src, "--dst", self.dst, "--range", "1-1", "--anchor-after", "^anchor")[0], 0)
        self.assertEqual(read("b.c"), "head\n\n// note\none\n\nanchor\ntwo\n\ntail\n")

    def test_back_over_comments_stops_at_code_or_at_the_top(self):
        args = ["--src", self.src, "--dst", self.dst, "--range", "1-1", "--anchor-before", "^anchor"]
        self.assertEqual(run(*args, "--back-over-comments")[0], 0)
        self.assertEqual(read("b.c"), "head\none\n\n\n// note\nanchor\ntail\n")
        write("b.c", "// top\nanchor\n")
        self.assertEqual(run(*args, "--back-over-comments")[0], 0)
        self.assertEqual(read("b.c"), "two\n\n// top\nanchor\n")

    def test_guards_that_pass_let_the_move_run(self):
        args = ["--src", self.src, "--dst", self.dst, "--range", "2-3", "--append"]
        self.assertEqual(run(*args, "--expect-start", "^two", "--expect-end", "^three")[0], 0)

    def test_each_refusal_changes_nothing(self):
        base = ["--src", self.src, "--dst", self.dst, "--append"]
        refusals = [
            (base + ["--range", "x"], "bad --range"),
            (base + ["--range", "3-2"], "need 1 <= START"),
            (base + ["--range", "0-2"], "need 1 <= START"),
            (base + ["--range", "1-99"], "runs past"),
            (base + ["--range", "1-2", "--expect-start", "^zzz"], "--expect-start failed"),
            (base + ["--range", "1-2", "--expect-end", "^zzz"], "--expect-end failed"),
            (base + ["--range", "1-3", "--range", "3-4"], "overlap"),
            (["--src", self.src, "--dst", self.dst, "--range", "1-1", "--anchor-before", "^none"], "not found"),
            (["--src", self.src, "--dst", self.src, "--range", "1-1", "--append"], "must differ"),
        ]
        for argv, reason in refusals:
            result, _ = run(*argv)
            self.assertIn(reason, str(result))
        self.assertEqual((read("a.c"), read("b.c")), (SOURCE, TARGET))

    def test_a_dry_run_writes_nothing_even_into_itself(self):
        result, out = run("--src", self.src, "--dst", self.src, "--range", "1-1", "--append", "--dry-run")
        self.assertEqual(result, 0)
        self.assertIn("dry run; nothing written", out)
        self.assertEqual(read("a.c"), SOURCE)

    def test_crlf_is_refused(self):
        write("crlf.c", "a\r\nb\r\n")
        result, _ = run("--src", os.path.join(WORK, "crlf.c"), "--dst", self.dst, "--range", "1-1", "--append")
        self.assertIn("CRLF", str(result))

    def test_the_script_runs_as_a_program(self):
        old = sys.argv
        sys.argv = ["move_code.py", "--src", self.src, "--dst", self.dst, "--range", "1-1", "--append"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "move_code.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
