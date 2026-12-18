#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for add_cspell_words, which the pre-commit hook runs to add words to cspell.json.
#
#   Usage:  python tools/git-hooks/test_add_cspell_words.py
#
# The script reads and writes cspell.json in the current directory. Each test works in
# build/test_add_cspell_words/, and thus the tracked cspell.json does not change.

import contextlib
import io
import json
import os
import runpy
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SCRIPT = os.path.join(HERE, "add_cspell_words.py")
WORK = os.path.join(ROOT, "build", "test_add_cspell_words")


def run(*words):
    """Runs the script in WORK with the words as its arguments, and gives what it printed."""
    old_argv = sys.argv
    old_cwd = os.getcwd()
    sys.argv = [SCRIPT] + list(words)
    os.chdir(WORK)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            runpy.run_path(SCRIPT, run_name="__main__")
    finally:
        os.chdir(old_cwd)
        sys.argv = old_argv
    return out.getvalue()


def config(words, **extra):
    data = dict(extra)
    if words is not None:
        data["words"] = words
    with open(os.path.join(WORK, "cspell.json"), "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def words():
    with open(os.path.join(WORK, "cspell.json"), encoding="utf-8") as handle:
        return json.load(handle).get("words")


class TheWords(unittest.TestCase):
    def setUp(self):
        os.makedirs(WORK, exist_ok=True)

    def test_no_word_changes_nothing(self):
        config(["b"])
        self.assertEqual(run("", ""), "")
        self.assertEqual(words(), ["b"])

    def test_a_sorted_list_stays_sorted_and_case_is_ignored(self):
        config(["alpha", "Gamma"])
        said = run("beta", "ALPHA", "beta", "delta")
        self.assertEqual(words(), ["alpha", "beta", "delta", "Gamma"])
        self.assertIn("added 2 word(s): beta, delta", said)

    def test_an_unsorted_list_takes_the_words_at_its_end(self):
        config(["zeta", "alpha"])
        run("beta")
        self.assertEqual(words(), ["zeta", "alpha", "beta"])

    def test_known_words_leave_the_file_as_it_is(self):
        config(["alpha"], language="en")
        with open(os.path.join(WORK, "cspell.json"), encoding="utf-8") as handle:
            before = handle.read()
        self.assertEqual(run("Alpha"), "")
        with open(os.path.join(WORK, "cspell.json"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), before)

    def test_an_import_does_not_run_the_script(self):
        loaded = runpy.run_path(SCRIPT, run_name="add_cspell_words")
        self.assertIn("main", loaded)

    def test_a_file_with_no_list_takes_a_new_one(self):
        config(None, language="en")
        run("omega")
        self.assertEqual(words(), ["omega"])


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
