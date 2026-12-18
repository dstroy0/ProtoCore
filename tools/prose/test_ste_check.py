#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for ste_check.py, the ASD-STE100 check of the technical documents.
#
#   Usage:  python tools/prose/test_ste_check.py
#
# Each test writes a small tree under build/ and runs one part of the check over it.

import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import ste_check  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_ste_check")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def said(argv):
    """(status, what main printed) for main(argv)."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    with contextlib.redirect_stdout(out):
        status = ste_check.main(["ste_check.py"] + list(argv))
    out.flush()
    return status, out.buffer.getvalue().decode("utf-8")


class TheDocuments(unittest.TestCase):
    def test_which_files_are_technical_documents(self):
        tree = fresh("documents")
        for name in (
            "README.md",
            "notes.md",
            "docs/guide.md",
            "docs/deep/part.md",
            "docs/table.txt",
            "other/README.md",
            "other/page.md",
            "build/README.md",
            ".hidden/README.md",
            "nested/.git/HEAD",
            "nested/README.md",
        ):
            write(os.path.join(tree, name), "Text.\n")
        named = os.path.join(tree, "notes.md")
        found = [os.path.relpath(one, tree).replace("\\", "/") for one in ste_check.documents([tree, named])]
        self.assertEqual(["README.md", "docs/deep/part.md", "docs/guide.md", "notes.md", "other/README.md"], found)


class TheProse(unittest.TestCase):
    def test_the_lines_that_are_not_prose(self):
        text = "\n".join(
            [
                "Plain `code` and [a link](x.md) and https://a.b and $x$ and **bold** and a_name.",
                "```",
                "code in a fence",
                "```",
                "$$",
                "x = 1",
                "$$",
                "<!-- a comment on one line -->",
                "<!-- a comment that opens",
                "and goes on",
                "and closes -->",
                "# A heading",
                "| a | table |",
                "<div>",
                "    indented code",
                "## License",
                "Text of the license.",
                "## Next",
                "Prose again.",
            ]
        )
        lines = ste_check.prose_lines(text)
        self.assertEqual(
            "Plain  CODE  and a link and  CODE  and  CODE  and bold and a_name.",
            lines[0][1],
        )
        kept = [(number, prose) for number, prose in lines if prose]
        self.assertEqual([1, 19], [number for number, _ in kept])
        self.assertEqual([12, 13, 14, 15, 16, 17, 18], [number for number, prose in lines if not prose])

    def test_the_paragraphs_and_the_sentences(self):
        lines = [(1, "One. Two e.g. three."), (2, "Four."), (3, ""), (4, "- An item."), (5, "1. A step. B step.")]
        blocks = list(ste_check.paragraphs(lines))
        self.assertEqual(3, len(blocks))
        said = list(ste_check.sentences(blocks[0]))
        self.assertEqual([(1, "One.", False), (1, "Two e.g three.", False), (1, "Four.", False)], said)
        self.assertEqual([(4, "An item.", False)], list(ste_check.sentences(blocks[1])))
        self.assertEqual([(5, "A step.", True), (5, "B step.", True)], list(ste_check.sentences(blocks[2])))
        blocks = list(ste_check.paragraphs(ste_check.prose_lines("** **\n\n")))
        self.assertEqual([[(1, " ")]], blocks)
        self.assertEqual([], list(ste_check.sentences(blocks[0])))

    def test_a_technical_name(self):
        for word in ("CODE", "x86", "a_name", "McName", "RFC"):
            self.assertTrue(ste_check.is_name(word), word)
        for word in ("word", "Word"):
            self.assertFalse(ste_check.is_name(word), word)
        self.assertTrue(ste_check.participle("opened"))
        self.assertTrue(ste_check.participle("written"))
        self.assertFalse(ste_check.participle("open"))


class TheFindings(unittest.TestCase):
    def test_each_rule(self):
        tree = fresh("findings")
        page = os.path.join(tree, "page.md")
        long = " ".join(["word"] * 26) + "."
        step = "1. " + " ".join(["word"] * 21) + "."
        write(
            page,
            "\n".join(
                [
                    "A. B. C. D. E. F. G.",
                    "",
                    "1. A. B. C. D. E. F. G.",
                    "",
                    long,
                    "",
                    step,
                    "",
                    "The tool is reading the file. The file is not opened. The file is also written.",
                    "The thing and the string stay. The McRunning man and the x86ing part stay. A pinging stays.",
                    "The file has opened. The file has open. The file has pinged.",
                    "The file is pinging. The file is spring. The file is.",
                    "The tool is pinged and is checked by me.",
                    "Zebra yak.",
                ]
            )
            + "\n",
        )
        found = ste_check.findings(page, {"the", "file", "tool"}, {"pinging", "pinged"})
        rules = [(number, rule) for number, rule, _ in found]
        self.assertIn((1, "paragraph"), rules)
        self.assertNotIn((3, "paragraph"), rules)
        self.assertIn((5, "sentence"), rules)
        self.assertIn((7, "sentence"), rules)
        text = [what for _, _, what in found]
        self.assertIn("reading", text)
        self.assertIn("is reading", text)
        self.assertIn("is opened", text)
        self.assertIn("is written", text)
        self.assertIn("has opened", text)
        self.assertNotIn("has open", text)
        self.assertNotIn("has pinged", text)
        self.assertNotIn("is pinging", text)
        self.assertNotIn("is spring", text)
        self.assertNotIn("is pinged", text)
        self.assertIn("is checked", text)
        unlisted = [what for _, rule, what in found if rule == "word"]
        self.assertIn("zebra", unlisted)
        self.assertIn("yak", unlisted)
        self.assertNotIn("mcrunning", unlisted)
        ing = [what for _, rule, what in found if rule == "ing"]
        self.assertEqual(["reading"], ing)
        self.assertNotIn("word", [rule for _, rule, _ in ste_check.findings(page, set(), set())])

    def test_the_lists_and_the_ratchet(self):
        tree = fresh("lists")
        words = os.path.join(tree, "words.tsv")
        write(words, "# a comment\n\nAlpha\tnote\nbeta\n")
        self.assertEqual({"alpha", "beta"}, ste_check.word_list(words))
        ratchet = os.path.join(tree, "ratchet.tsv")
        write(ratchet, "a.md\t3\nb.md\tmany\nc.md\n")
        self.assertEqual({"a.md": 3}, ste_check.ratchet_read(ratchet))
        self.assertEqual({}, ste_check.ratchet_read(os.path.join(tree, "none.tsv")))


class TheRun(unittest.TestCase):
    def test_each_mode(self):
        tree = fresh("run")
        write(os.path.join(tree, "README.md"), "The file is opened.\n")
        write(os.path.join(tree, "docs", "clean.md"), "The tool reads the file.\n")
        words = os.path.join(tree, "words.tsv")
        write(words, "the\ntool\nreads\nfile\nopened\n")
        ratchet = os.path.join(tree, "gate", "ratchet.tsv")
        write(os.path.join(tree, "gate", "ste_names.txt"), "opened\n")
        here = os.getcwd()
        os.chdir(tree)
        try:
            status, text = said(["--words", "words.tsv"])
            self.assertEqual(1, status)
            self.assertIn("README.md:1: passive: is opened", text)
            self.assertIn("ste: 1 findings in 2 documents", text)
            status, text = said(["--ratchet-write", ratchet, "."])
            self.assertEqual(0, status)
            self.assertIn("ste: 2 documents written to", text)
            with open(ratchet, encoding="utf-8") as handle:
                self.assertEqual("README.md\t0\ndocs/clean.md\t0\n", handle.read())
            status, text = said(["--ratchet", ratchet])
            self.assertEqual(0, status)
            os.remove(os.path.join(tree, "gate", "ste_names.txt"))
            status, text = said(["--ratchet", ratchet])
            self.assertEqual(1, status)
            self.assertIn("ste: README.md carries 1 findings, 0 allowed", text)
            status, text = said([os.path.join("docs", "clean.md")])
            self.assertEqual(0, status)
            self.assertIn("ste: 0 findings in 1 documents", text)
        finally:
            os.chdir(here)

    def test_the_program(self):
        tree = fresh("program")
        write(os.path.join(tree, "README.md"), "The tool reads the file.\n")
        done = subprocess.run(
            [sys.executable, os.path.join(HERE, "ste_check.py"), tree], capture_output=True, text=True
        )
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
