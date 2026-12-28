#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_secrets: a planted secret of each kind fails, and so does an entry with no use.

Usage: python tools/ci_tooling/check/test_check_secrets.py
"""

import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_secrets as cs

WORK = os.path.join(ROOT, "build", "test_check_secrets")
# Each planted value comes from parts. Thus this file has none of them.
TOKEN = "gh" + "p_" + "a1B2" * 9
KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + "MC4CAQAwBQYDK2Vw" + "\n-----END PRIVATE KEY-----\n"
LITERAL = "pass" + 'word = "correct-horse"\n'


class Secrets(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(os.path.join(WORK, "src"))
        subprocess.run(["git", "init", "-q", WORK], check=True)
        self.put("src/a.c", "int a;\n")

    def tearDown(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def put(self, name, text):
        path = os.path.join(WORK, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)

    def said(self, known=None):
        names, found = cs.scan(WORK)
        return cs.problems(names, found, known or {})

    def test_a_clean_tree_passes(self):
        self.put("examples/a.ino", "pass" + f'word = "{cs.PLACEHOLDER}";\n')
        self.put("docs/learn/rfc.txt", KEY)
        self.assertEqual([], self.said())

    def test_each_kind_is_found_and_not_printed(self):
        for value, what in ((TOKEN, "a token of GitHub"), (KEY, "a private key"), (LITERAL, "as a literal")):
            self.put("src/b.c", value)
            said = "\n".join(self.said())
            self.assertIn("src/b.c:1", said)
            self.assertIn(what, said)
            self.assertNotIn(value.strip(), said)

    def test_a_file_that_holds_a_secret(self):
        self.put("keys/id_ed25519", "x")
        self.assertIn("keys/id_ed25519: the file is one that holds a secret", self.said())

    def test_the_list_must_agree(self):
        self.put("src/b.c", LITERAL)
        self.assertEqual([], self.said({"src/b.c": 1}))
        self.assertIn("src/b.c: 1 values, and the list has 2", self.said({"src/b.c": 2}))
        self.assertIn(
            "src/a.c: the list has it, and no rule finds a value there", self.said({"src/b.c": 1, "src/a.c": 1})
        )

    def test_a_tree_with_no_source_fails(self):
        os.remove(os.path.join(WORK, "src", "a.c"))
        self.assertIn("there is no source to read", self.said())

    def test_each_entry_has_a_reason(self):
        self.put("list.txt", "# head\n\nsrc/a.c 1 a reason\n")
        self.assertEqual({"src/a.c": 1}, cs.read_known(os.path.join(WORK, "list.txt")))
        self.put("list.txt", "src/a.c 1\n")
        self.assertRaises((SystemExit, ValueError), cs.read_known, os.path.join(WORK, "list.txt"))

    def test_this_tree_passes(self):
        self.assertEqual(0, cs.main())


if __name__ == "__main__":
    unittest.main()
