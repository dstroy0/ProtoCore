#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for shape, which reduces a file to its shape.

Usage: python tools/repotools/lib/repotools/test_shape.py

The tests write small files in build/test_shape/.
"""

import os
import shutil
import sys
import unittest

_at = os.path.dirname(os.path.abspath(__file__))
while _at != os.path.dirname(_at) and not os.path.isdir(os.path.join(_at, "lib", "repotools")):
    _at = os.path.dirname(_at)
sys.path.insert(0, os.path.join(_at, "lib"))

from repotools import shape  # noqa: E402

REPO = os.path.abspath(os.path.join(_at, "..", ".."))
WORK = os.path.join(REPO, "build", "test_shape")


def write(name, text):
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return path


class TheCTokens(unittest.TestCase):
    def test_each_kind(self):
        tokens = shape.c_tokens('x1 = 0x1Fu + 2.5e-3f; s = "a\\"b" \'c\'; p->q <<= 1; @')
        kinds = [kind for kind, _ in tokens]
        self.assertEqual(tokens[2], ("num", "0x1Fu"))
        self.assertEqual(tokens[4], ("num", "2.5e-3f"))
        self.assertIn(("str", '"a\\"b"'), tokens)
        self.assertIn(("op", "->"), tokens)
        self.assertIn(("op", "<<="), tokens)
        self.assertEqual(set(kinds), {"id", "num", "str", "op"})

    def test_an_unclosed_quote_opens_no_token(self):
        self.assertEqual(shape.c_tokens('"abc'), [("id", "abc")])


class TheComments(unittest.TestCase):
    def test_comments_blank_and_literals_stay(self):
        text = 'e = "q\\"q"; a = "http://x/*y*/"; // tail\nb = \'/\'; /* one\ntwo */ c / d;'
        blanked = shape._blank_c_comments(text)
        self.assertEqual(len(blanked), len(text))
        self.assertEqual(blanked.count("\n"), text.count("\n"))
        self.assertIn('"http://x/*y*/"', blanked)
        self.assertNotIn("tail", blanked)
        self.assertNotIn("one", blanked)
        self.assertIn("c / d", blanked)

    def test_an_open_end_stops_at_the_end_of_the_text(self):
        self.assertEqual(shape._blank_c_comments('"open'), '"open')
        self.assertEqual(shape._blank_c_comments("x // end"), "x       ")
        self.assertEqual(shape._blank_c_comments("x /* a * b *").strip(), "x")
        self.assertEqual(shape._blank_c_comments("x /"), "x /")


class ThePython(unittest.TestCase):
    def test_docstrings_comments_and_layout_go(self):
        pairs = shape._py_pairs('"""Module."""\n# note\ndef f(a):\n    """Doc."""\n    return a + 1, "s"\n')
        self.assertEqual(
            pairs,
            [
                ("id", "def"),
                ("id", "f"),
                ("op", "("),
                ("id", "a"),
                ("op", ")"),
                ("op", ":"),
                ("id", "return"),
                ("id", "a"),
                ("op", "+"),
                ("num", "1"),
                ("op", ","),
                ("str", '"s"'),
            ],
        )

    def test_a_file_that_does_not_tokenize_gives_none(self):
        self.assertIsNone(shape._py_pairs("x = (\n"))
        self.assertIsNone(shape._py_pairs("if x:\n        a\n    b\n"))


class TheShell(unittest.TestCase):
    def test_words_by_kind(self):
        pairs = shape._shell_pairs("# comment\n\necho 12 $HOME name\n")
        self.assertEqual(pairs, [("id", "echo"), ("num", "12"), ("op", "$HOME"), ("id", "name")])


class TheShape(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def test_two_copies_that_drift_in_names_and_prose_share_one_shape(self):
        first = shape.of(write("a.c", "// one\nint loculus(int n) { return n + 1; }\n"))
        second = shape.of(write("b.c", "/* two */\r\nint index_of(int k) { return k + 1; }\r\n"))
        self.assertEqual(first.shaped, second.shaped)
        self.assertNotEqual(first.exact, second.exact)
        self.assertEqual((first.lines, first.tokens), (3, 13))
        third = shape.of(write("c.c", "int index_of(int k) { return k + 2; }\n"))
        self.assertNotEqual(first.shaped, third.shaped)

    def test_each_family_and_an_unshaped_file(self):
        self.assertFalse(shape.of(write("a.py", "x = 1\n")).unshaped())
        self.assertEqual(shape.of(write("s.c", 'char *s = "one";\n')).tokens, 6)
        self.assertFalse(shape.of(write("a.sh", "echo x\n")).unshaped())
        self.assertTrue(shape.of(write("a.md", "text\n")).unshaped())
        broken = shape.of(write("b.py", "x = (\n"))
        self.assertTrue(broken.unshaped())
        self.assertEqual(broken.tokens, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
