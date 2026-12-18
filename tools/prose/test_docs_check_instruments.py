#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for the three instruments of docs_check: --rate, --plain and --sample.
#
#   Usage:  python tools/prose/test_docs_check_instruments.py
#
# Each test writes a small tree under build/, runs one instrument over it, and checks what the instrument prints and
# writes.

import contextlib
import io
import os
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

from docs_check import rate, readings, sample  # noqa: E402
from docs_check import plain as plain_view  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_docs_check_instruments")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def said(call, *args):
    """(status, what the call printed to stdout and to stderr)."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = call(*args)
    out.flush()
    return status, out.buffer.getvalue().decode("utf-8") + err.getvalue()


def sentences_of(words, count):
    """count sentences of the given lengths in turn, each word plain English."""
    out = []
    for at in range(count):
        size = words[at % len(words)]
        out.append(" ".join(["Word"] + ["text"] * (size - 1)) + ".")
    return " ".join(out)


class TheRate(unittest.TestCase):
    def test_the_parts_of_a_rate(self):
        words, hits = rate.words_and_hits(
            "A tapestry. `a tapestry` \\texttt{tapestry} \\(x\\) \\emph{y}\n% a tapestry\n"
        )
        self.assertEqual(3, words)
        self.assertEqual(1, sum(n for _, n in hits))
        self.assertEqual([3, 4], rate.sentences("One two three. Four five six seven. Hi."))
        self.assertEqual((0.0, 0.0, 0.0), rate.burstiness([3, 4]))
        mean, spread, cv = rate.burstiness([4, 4, 4, 4, 4])
        self.assertEqual((4.0, 0.0, 0.0), (mean, spread, cv))
        self.assertEqual("reads like this tree", rate.verdict(0.0))
        self.assertEqual("reads human", rate.verdict(400.0))
        self.assertEqual("READS LIKE A MACHINE", rate.verdict(900.0))

    def test_a_rate_over_a_tree(self):
        tree = fresh("rate")
        write(os.path.join(tree, "clean.md"), sentences_of([4, 9, 14, 30, 6], 60))
        write(os.path.join(tree, "human.md"), sentences_of([5, 12], 100) + " Rather a tapestry. A tapestry.")
        write(os.path.join(tree, "machine.md"), sentences_of([5], 40) + " A tapestry." * 30)
        write(os.path.join(tree, "short.md"), "A few words.")
        write(os.path.join(tree, "one.tex"), " ".join(["word"] * 300))
        write(os.path.join(tree, "build", "skipped.md"), sentences_of([5], 100))
        write(os.path.join(tree, "page.txt"), sentences_of([5], 100))
        status, text = said(rate.show_rate, [tree, os.path.join(tree, "short.md")])
        self.assertEqual(0, status)
        for one in ("reads like this tree", "reads human", "READS LIKE A MACHINE", "coefficient of variation"):
            self.assertIn(one, text)
        self.assertIn("x human", text)
        self.assertIn("absent from human prose", text)
        self.assertNotIn("skipped.md", text)

    def test_a_rate_with_no_hit_and_no_rhythm(self):
        tree = fresh("rate_quiet")
        write(os.path.join(tree, "one.md"), " ".join(["word"] * 300))
        status, text = said(rate.show_rate, [tree])
        self.assertNotIn("the shapes carrying it", text)
        self.assertNotIn("coefficient of variation", text)
        write(os.path.join(tree, "one.md"), "A few words.")
        status, text = said(rate.show_rate, [tree])
        self.assertNotIn("per 100k overall", text)

    def test_the_default_roots(self):
        tree = fresh("rate_default")
        write(os.path.join(tree, "docs", "page.md"), sentences_of([5, 9], 60))
        here = os.getcwd()
        os.chdir(tree)
        try:
            status, text = said(rate.show_rate, [])
            self.assertIn("page.md", text)
            shutil.rmtree(os.path.join(tree, "docs"))
            status, text = said(rate.show_rate, [])
            self.assertEqual(2, status)
        finally:
            os.chdir(here)

    def test_the_reading_runs_the_rate(self):
        tree = fresh("rate_reading")
        write(os.path.join(tree, "page.md"), sentences_of([5, 9], 60))
        status, text = said(readings.reading, ["--rate", tree], lambda name: None)
        self.assertEqual(0, status)


class ThePlainView(unittest.TestCase):
    def test_the_readable_paragraphs(self):
        text = "\n".join(
            [
                "# A heading of the page that has more words than the least count",
                "",
                "A sentence with **bold** and a [link](x.md) and `code` and $x$ that runs on for a while here.",
                "- a list item that also has enough words to stay in the view of the page",
                "1. a numbered item that also has enough words to stay in the view of the page",
                "`a_long_name_in_code` and `another_long_name` here",
                "% a comment of TeX that has enough words to stay in the view of the page",
                "```",
                "code that the view drops whatever its length is in words or in characters",
                "```",
                "        an indented block of code that the view drops whatever its length",
                "| a | table | row |",
                "a = b & c \\\\",
                "----",
                "12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890",
                "$$ display $$ and \\[ more \\] math that leaves little of the line behind it",
                "\\begin{equation} x \\end{equation}",
                "Short.",
                "",
                "Another paragraph of plain words that runs long enough to pass the least count of words.",
            ]
        )
        found = plain_view.readable(text, 12)
        self.assertEqual(4, len(found), found)
        self.assertTrue(found[0].startswith("A heading of the page"))
        self.assertNotIn("**", found[1])
        self.assertIn("link", found[1])
        self.assertTrue(found[2].startswith("a comment of TeX"))
        self.assertTrue(found[-1].startswith("Another paragraph"))
        self.assertEqual(0.0, plain_view.characters_fraction("   "))
        self.assertEqual([], plain_view.readable("\n`a_long_name` `b_long_name` z\n", 12))

    def test_the_plain_command(self):
        tree = fresh("plain")
        page = os.path.join(tree, "page.md")
        write(page, "A paragraph of plain words that runs long enough to pass the least count of words.\n")
        tool = os.path.join(tree, "tool.py")
        write(tool, "# A comment of plain words that runs long enough to pass the least count of words.\nx = 1\n")
        out = os.path.join(tree, "out.txt")
        kept = sys.argv
        try:
            sys.argv = ["docs_check", "--plain", page, tool, "--out", out]
            status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            self.assertEqual(0, status)
            self.assertIn("written to", text)
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(2, len(handle.read().strip().split("\n\n")))
            sys.argv = ["docs_check", "--plain", "--headers", page]
            status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            self.assertIn("A paragraph of plain words", text)
        finally:
            sys.argv = kept


class TheSample(unittest.TestCase):
    def test_a_sample_under_a_budget(self):
        tree = fresh("sample")
        paragraph = "A paragraph of plain words that runs long enough to pass the least count of words here."
        write(os.path.join(tree, "a.md"), paragraph + "\n\n" + paragraph + "\n\nShort one.\n")
        write(os.path.join(tree, "b.md"), paragraph + "\n")
        write(os.path.join(tree, "c.md"), paragraph + "\n")
        write(os.path.join(tree, "no_replicate_", "d.md"), paragraph + "\n")
        kept = sys.argv
        try:
            sys.argv = ["docs_check", "--sample", "--words", "40", tree]
            status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            self.assertEqual(0, status)
            self.assertIn("1 file(s) held back", text)
            self.assertIn("34 words", text)
            sys.argv = ["docs_check", "--sample", tree]
            status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            self.assertIn("68 words", text)
            self.assertIn("3 file(s)", text)
            sys.argv = ["docs_check", "--sample", "--words", "34", tree]
            status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            self.assertIn("34 words, ", text)
            self.assertIn("1 file(s)", text)
            sys.argv = ["docs_check", "--sample", "--words"]
            with self.assertRaises(SystemExit):
                readings.reading(sys.argv[1:], lambda name: None)
            sys.argv = ["docs_check", "--sample"]
            with self.assertRaises(SystemExit):
                readings.reading(sys.argv[1:], lambda name: None)
            sys.argv = ["docs_check", "--sample", "README.md"]
            here = os.getcwd()
            os.chdir(tree)
            try:
                status, text = said(readings.reading, sys.argv[1:], lambda name: None)
            finally:
                os.chdir(here)
            self.assertIn("README.md", text)
        finally:
            sys.argv = kept
        self.assertTrue(sample.closed("x/no_replicate_/y.md"))
        self.assertFalse(sample.closed("x/y.md"))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
