#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for submission_check.py, the register report on a contribution.
#
#   Usage:  python tools/prose/test_docs_check_submission.py
#
# Each test writes a small submission under build/ and reads the report on it.

import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import submission_check  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_docs_check_submission")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    if os.path.isdir(where):
        for here, dirs, names in os.walk(where):
            for one in names:
                os.chmod(os.path.join(here, one), stat.S_IWRITE | stat.S_IREAD)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


class KeptBytes(io.BytesIO):
    """A byte buffer that keeps its bytes when main() closes the text wrapper over it."""

    kept = b""

    def close(self):
        self.kept = self.getvalue()
        super().close()


class Console(object):
    """A stand-in for sys.stdout. main() reads only its buffer."""

    def __init__(self):
        self.buffer = KeptBytes()


def said(argv):
    """(status, the report) for main() with sys.argv set to argv."""
    out = Console()
    kept = sys.argv
    sys.argv = ["submission_check.py"] + list(argv)
    try:
        with contextlib.redirect_stdout(out):
            status = submission_check.main()
    finally:
        sys.argv = kept
    raw = out.buffer.kept if out.buffer.closed else out.buffer.getvalue()
    return status, raw.decode("utf-8")


class TheParts(unittest.TestCase):
    def test_the_read_of_one_file(self):
        tree = fresh("text")
        page = os.path.join(tree, "page.txt")
        write(page, "Plain words.\n")
        self.assertEqual("Plain words.\n", submission_check.text_of(page))
        self.assertIsNone(submission_check.text_of(os.path.join(tree, "none.txt")))
        with open(os.path.join(tree, "nul.txt"), "wb") as handle:
            handle.write(b"a\x00b")
        self.assertIsNone(submission_check.text_of(os.path.join(tree, "nul.txt")))
        kept = submission_check.LARGE
        submission_check.LARGE = 4
        try:
            self.assertIsNone(submission_check.text_of(page))
        finally:
            submission_check.LARGE = kept

    def test_the_prose_of_a_file(self):
        self.assertEqual(["", "# a comment"], submission_check.prose_of("a.py", ["x = 1", "# a comment"]))
        self.assertEqual(["x = 1", "a line"], submission_check.prose_of("a.txt", ["x = 1", "a line"]))

    def test_the_walk(self):
        tree = fresh("walk")
        for name in ("a.md", "sub/b.txt", "build/c.md"):
            write(os.path.join(tree, name), "Text.\n")
        named = os.path.join(tree, "a.md")
        found = [os.path.relpath(one, tree).replace("\\", "/") for one in submission_check.walk([tree, named])]
        self.assertEqual(["a.md", "a.md", "sub/b.txt"], found)

    def test_git(self):
        self.assertIsNone(submission_check.git(os.path.join(WORK, "no_such_folder"), "ls-files"))
        self.assertIsNone(submission_check.git(ROOT, "no-such-command"))
        self.assertIn("README.md", submission_check.git(ROOT, "ls-files", "README.md"))

    def test_the_ratios(self):
        self.assertEqual(float("inf"), submission_check.excess("absent from the table", 1.0))
        self.assertEqual(0.0, submission_check.excess("absent from the table", 0.0))
        pattern = next(iter(submission_check.HUMAN_RATE))
        human = submission_check.HUMAN_RATE[pattern]
        self.assertEqual(2.0, submission_check.excess(pattern, 2 * human))
        self.assertEqual("absent", submission_check.times(1.0, 0.0))
        self.assertEqual("-", submission_check.times(0.0, 0.0))
        self.assertEqual("2.0", submission_check.times(4.0, 2.0))
        self.assertEqual("is X ... the", submission_check.readable(r"\bis\s+[\w-]+.{1,40}\bthe\b"))
        self.assertGreater(submission_check.phrase_human(), 0.0)

    def test_a_register_with_no_prose_and_with_no_hit(self):
        out = io.StringIO()
        submission_check.register(out, {}, 0)
        self.assertIn("no prose was read", out.getvalue())
        out = io.StringIO()
        submission_check.register(out, {}, 100)
        self.assertIn("the whole banned list", out.getvalue())
        self.assertNotIn("token", out.getvalue())


class TheReport(unittest.TestCase):
    def test_a_submission(self):
        tree = fresh("submission")
        write(
            os.path.join(tree, "page.md"),
            "We read it rather than guess at it. That is what makes the tool work, and nothing else.\n",
        )
        write(os.path.join(tree, "notes.txt"), "Plain words of a note that has no banned phrase in it.\n")
        write(os.path.join(tree, "tool.py"), "# A comment of plain words.\nx = 1\n")
        write(os.path.join(tree, "picture.png"), "not read\n")
        write(os.path.join(tree, "data.csv"), "not read\n")
        with open(os.path.join(tree, "nul.md"), "wb") as handle:
            handle.write(b"a\x00b")
        status, text = said([tree])
        self.assertEqual(1, status)
        self.assertIn("SUBMISSION", text)
        self.assertIn("NOT READ", text)
        self.assertIn("nul.md", text)
        self.assertIn("6 file(s) offered, 3 read", text)
        self.assertIn("rather", text)
        self.assertIn("absent", text)
        self.assertIn("Nothing here is a verdict.", text)

    def test_a_clean_file_and_an_empty_submission(self):
        tree = fresh("clean")
        page = os.path.join(tree, "page.txt")
        write(page, "Plain words of a note.\n")
        status, text = said([page])
        self.assertEqual(0, status)
        self.assertIn("0 register hit(s).", text)
        empty = fresh("empty")
        status, text = said([empty])
        self.assertEqual(2, status)
        self.assertIn("no file was read", text)
        status, text = said([])
        self.assertEqual(2, status)
        self.assertIn("usage:", text)

    def test_the_tree_mode(self):
        tree = fresh("tree")
        write(os.path.join(tree, "page.md"), "Plain words of a page.\n")
        kept = os.environ.get("GIT_CEILING_DIRECTORIES")
        os.environ["GIT_CEILING_DIRECTORIES"] = WORK
        try:
            status, text = said(["--tree", tree])
            self.assertEqual(2, status)
            self.assertIn("is not a git repository", text)
            subprocess.run(["git", "init", "-q", tree], check=True)
            subprocess.run(["git", "-C", tree, "add", "page.md"], check=True)
            status, text = said(["--tree", tree])
            self.assertEqual(0, status)
            self.assertIn("TRACKED IN", text)
            self.assertIn("1 file(s) offered, 1 read", text)
        finally:
            if kept is None:
                del os.environ["GIT_CEILING_DIRECTORIES"]
            else:
                os.environ["GIT_CEILING_DIRECTORIES"] = kept

    def test_the_program(self):
        done = subprocess.run([sys.executable, os.path.join(HERE, "submission_check.py")], capture_output=True)
        self.assertEqual(2, done.returncode)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
