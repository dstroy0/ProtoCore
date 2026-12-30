#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for matrix.py and quotes.py. Each one puts a small tree under build/, and a defect must have its name in the
output.

    python tools/ci_tooling/trace/test_trace_source.py
"""

import contextlib
import io
import os
import shutil
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.trace import matrix, quotes  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_trace_source")
RULE = """
RFC 700                     A Small Protocol                  March 2026


1.  Frames

   A sender MUST put the length in the first byte of the frame.

2.  Errors

   A receiver SHOULD close the connection after a frame that is too long.
"""
CODE = """// RFC 700 is the protocol of this file.

// RFC 700 sec 1: "A sender MUST put the length in the first byte of the frame".
int frame_begin(int length)
{
    return length;
}
"""
CASE = """// RFC 700 sec 1: "A sender MUST put the length in the first byte of the frame".
void test_the_first_byte_is_the_length(void)
{
    TEST_ASSERT_EQUAL(4, frame_begin(4));
}
"""


def put(name, text):
    path = os.path.join(WORK, *name.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        out.write(text)


class SmallTree(unittest.TestCase):
    """A tree with one document, one source and one test."""

    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        put("docs/learn/rfc/text/rfc700.txt", RULE)
        put("deps/idemIP/docs/learn/RFC/rfc700.txt", RULE)
        put("deps/idemIP/docs/learn/RFC/README.md", "no text")
        put("deps/idemIP/docs/learn/NIST/fips198-1.txt", "FIPS 1\n")
        put("deps/idemIP/docs/learn/NIST/README.md", "no text")
        put("src/frame.c", CODE)
        put("src/ports/arduino/frame.c", CODE)
        put("test/unit/src/test_frame/test_frame.c", CASE)
        put("test/unit/src/test_frame/unity_runner.c", CASE)
        put("register.txt", "# the head\n")
        put("quotes.txt", "# the head\n")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.addCleanup(os.chdir, os.getcwd())
        for owner, name, value in (
            (matrix, "ROOT", WORK),
            (matrix, "REGISTER", os.path.join(WORK, "register.txt")),
            (matrix, "HEADINGS", {}),
            (quotes, "REGISTER", os.path.join(WORK, "quotes.txt")),
        ):
            self.stack.enter_context(mock.patch.object(owner, name, value))

    def said(self, call, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = call(*args)
        return code, out.getvalue()

    def matrix(self, *args):
        with mock.patch.object(sys, "argv", ["matrix.py", *args]):
            return self.said(matrix.main)


class TheMatrix(SmallTree):
    def test_the_forwards_and_the_runners_are_no_part_of_the_tree(self):
        self.assertEqual(
            ["src/frame.c", "test/unit/src/test_frame/test_frame.c"], [path for path, _ in matrix.read_tree()]
        )

    def test_the_corpus_has_the_documents_that_the_code_names(self):
        self.assertEqual({"700", "FIPS198-1"}, set(matrix.read_texts()))
        self.assertEqual({"700"}, set(matrix.read_corpus()))
        self.assertEqual({}, matrix.read_corpus(os.path.join(WORK, "docs")))

    def test_a_clause_with_code_and_a_case_is_traced(self):
        self.matrix("--write")
        code, out = self.matrix("--check")
        self.assertEqual(0, code, out)
        with open(matrix.REGISTER, encoding="utf-8") as source:
            text = source.read()
        self.assertIn("src/frame.c:frame_begin ", text)
        self.assertIn("RFC700-2-SHOULD-1 ", text)
        self.assertNotIn("RFC700-1-MUST-1", text)
        self.assertEqual(0, self.matrix()[0])
        code, out = self.matrix("--prove")
        self.assertEqual(0, code)
        self.assertIn(", 0 that the gate does not name", out)

    def test_a_case_that_goes_away_opens_its_clause(self):
        self.matrix("--write")
        put("test/unit/src/test_frame/test_frame.c", CASE.replace("RFC 700 sec 1", "The text").replace('"', ""))
        code, out = self.matrix("--check")
        self.assertEqual(1, code)
        self.assertIn("RFC700-1-MUST-1 has no link to evidence", out)
        self.assertIn("test_frame.test_the_first_byte_is_the_length goes back to no clause", out)

    def test_a_function_that_changes_alone_needs_a_review(self):
        self.matrix("--write")
        put("src/frame.c", CODE.replace("return length;", "return length + 1;"))
        self.matrix("--write")
        code, out = self.matrix("--check")
        self.assertEqual(1, code)
        self.assertIn("src/frame.c:frame_begin changed, and its evidence did not", out)
        self.matrix("--review", "src/frame.c:frame_begin")
        self.assertEqual(0, self.matrix("--check")[0])

    def test_a_section_that_the_document_does_not_have(self):
        self.matrix("--write")
        put("src/frame.c", CODE.replace("sec 1:", "sec 9:"))
        self.assertIn("src/frame.c:3: RFC700 has no sec 9", self.matrix("--check")[1])

    def test_a_document_with_no_text_needs_a_reason(self):
        put("src/frame.c", CODE.replace("RFC 700 is", "RFC 700 and RFC 800 are"))
        self.matrix("--write")
        code, out = self.matrix("--check")
        self.assertEqual(1, code)
        self.assertIn("RFC800 has no text in the tree, and [document] has no reason", out)
        reason = "# the head\n\n[document]\n800 the text is not free\n"
        put("register.txt", reason)
        self.matrix("--write")
        self.assertEqual(1, self.matrix("--check")[0])
        put("register.txt", reason + "\n[text]\nthe text is not free\n")
        self.matrix("--write")
        self.assertEqual(0, self.matrix("--check")[0])


class TheHeadings(unittest.TestCase):
    TEXT = "\n1.  Frames\n\n   Some text.\n\n9 eXtended Frames\n   Some text.\n"

    def problems(self, texts, **headings):
        with mock.patch.object(matrix, "HEADINGS", headings):
            return matrix.heading_problems(texts)

    def test_a_heading_of_the_list_is_a_section(self):
        self.assertNotIn("9", matrix.section_names(self.TEXT))
        with mock.patch.object(matrix, "HEADINGS", {"X": {"9": "eXtended Frames"}}):
            self.assertIn("9", matrix.section_names(self.TEXT))
        self.assertEqual([], self.problems({"X": self.TEXT}, X={"9": "eXtended Frames"}))

    def test_an_entry_with_no_use_must_go(self):
        self.assertEqual(["HEADINGS has X, and the code does not name that document"], self.problems({}, X={"9": "a"}))
        self.assertEqual(["HEADINGS: X has no heading 8 Other"], self.problems({"X": self.TEXT}, X={"8": "Other"}))
        found = self.problems({"X": self.TEXT}, X={"1": "Frames"})
        self.assertEqual(["HEADINGS: the reader finds X sec 1, and the entry must go"], found)


class TheQuotations(SmallTree):
    def test_the_words_of_the_document_pass(self):
        code, out = self.said(quotes.main, [])
        self.assertEqual(0, code, out)
        self.assertIn("2 quotes checked against 1 documents, 0 not found", out)

    def test_other_words_fail_until_a_person_writes_them_down(self):
        put("src/frame.c", CODE.replace("first byte of the frame", "last byte of the frame"))
        code, out = self.said(quotes.main, [])
        self.assertEqual(1, code)
        self.assertIn("src/frame.c:3: no document this comment cites contains", out)
        self.assertEqual(0, self.said(quotes.main, ["--write"])[0])
        code, out = self.said(quotes.main, [])
        self.assertEqual(0, code, out)

    def test_a_quotation_that_begins_with_a_bracket(self):
        put("src/frame.c", CODE + '\n// The message is "[HELLO, a name, and a number]".\nstatic int hello;\n')
        self.assertEqual(1, self.said(quotes.main, [])[0])
        self.said(quotes.main, ["--write"])
        self.assertEqual(0, self.said(quotes.main, [])[0])

    def test_an_entry_with_no_quotation_must_go(self):
        put("quotes.txt", '# the head\n\n[of no document in the tree]\n"words that no comment has"\n')
        code, out = self.said(quotes.main, [])
        self.assertEqual(1, code)
        self.assertIn("1 entries in rfc_exempt.txt match no quotation", out)

    def test_find(self):
        self.assertIn("RFC 700:", self.said(quotes.main, ["--find", "close the connection after"])[1])

    def test_the_folders_of_the_tree(self):
        self.assertEqual(2, len(quotes.folders()))
        shutil.rmtree(os.path.join(WORK, "docs"))
        self.assertEqual(1, len(quotes.folders()))


if __name__ == "__main__":
    unittest.main()
