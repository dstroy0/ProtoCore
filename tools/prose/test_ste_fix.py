#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for ste_fix.py, the ASD-STE100 repairs that need no new word.
#
#   Usage:  python tools/prose/test_ste_fix.py
#
# Each test gives one part of the tool a line or a small tree under build/, and checks the change that it makes.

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

import ste_fix  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_ste_fix")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def applied(part):
    """The part with each candidate change made, from its end to its start."""
    for start, end, replacement in ste_fix.candidates(part):
        part = part[:start] + replacement + part[end:]
    return part


class Patched(object):
    """Sets attributes of a module for the life of a with block, and then puts the old values back."""

    def __init__(self, module, **values):
        self.module = module
        self.values = values
        self.kept = {}

    def __enter__(self):
        for name, value in self.values.items():
            self.kept[name] = getattr(self.module, name)
            setattr(self.module, name, value)
        return self

    def __exit__(self, *ignored):
        for name, value in self.kept.items():
            setattr(self.module, name, value)


class TheWords(unittest.TestCase):
    def test_the_word_lists(self):
        tree = fresh("words")
        table = os.path.join(tree, "t.tsv")
        write(table, "# a comment\n\nAlpha\tBeta\nGamma\tdelta\n")
        self.assertEqual({"alpha", "gamma"}, ste_fix.word_set(table))
        self.assertEqual(set(), ste_fix.word_set(os.path.join(tree, "none.tsv")))

    def test_the_forms_of_a_verb(self):
        self.assertEqual("passes", ste_fix.third_person("pass"))
        self.assertEqual("copies", ste_fix.third_person("copy"))
        self.assertEqual("plays", ste_fix.third_person("play"))
        self.assertEqual("ys", ste_fix.third_person("y"))
        self.assertEqual("reads", ste_fix.third_person("read"))
        self.assertEqual("runs", ste_fix.present_form("running", False))
        self.assertEqual("copies", ste_fix.present_form("copying", False))
        self.assertEqual("copy", ste_fix.present_form("copying", True))
        self.assertEqual("makes", ste_fix.present_form("making", False))
        self.assertIsNone(ste_fix.present_form("keeping", False))
        with Patched(ste_fix, ENGLISH={"read"}):
            self.assertIsNone(ste_fix.present_form("reading", False))

    def test_the_tests_of_a_change(self):
        self.assertTrue(ste_fix.better({"a": 2}, {"a": 1}))
        self.assertFalse(ste_fix.better({"a": 3}, {"a": 1, "b": 1}))
        self.assertFalse(ste_fix.better({"a": 1}, {"a": 1}))
        self.assertTrue(ste_fix.outside_code("a b c", 3))
        self.assertFalse(ste_fix.outside_code("a `b c", 4))
        self.assertFalse(ste_fix.outside_code("a (b c", 4))
        self.assertFalse(ste_fix.outside_code("a [b c", 4))


class TheCandidates(unittest.TestCase):
    def test_a_progressive_verb(self):
        self.assertEqual("The tool sends the file.", applied("The tool is sending the file."))
        self.assertEqual("They send the file.", applied("They are sending the file."))
        for part in (
            "The tool is sending",
            "The tool is sending now",
            "The tool is binding the file",
            "Use `x is sending the` here",
            "The tool is keeping the file",
        ):
            self.assertEqual([], ste_fix.candidates(part), part)

    def test_two_joined_clauses(self):
        self.assertEqual(
            "The tool reads the file. It writes the line", applied("The tool reads the file, and it writes the line")
        )
        self.assertEqual(
            "The tool reads the file. So it writes the line", applied("The tool reads the file, so it writes the line")
        )
        self.assertEqual(
            "The tool reads the file. It writes the line", applied("The tool reads the file: it writes the line")
        )
        for part in (
            "The tool reads the file, and the line goes",
            "One, two reads the file, and it writes the line",
            "Note: it reads the file, and it writes the line",
            "`x` y `z reads file and more, and it writes the line",
            "It reads, and it writes the line",
            "The tool reads the file, and it ends",
        ):
            self.assertEqual([], ste_fix.candidates(part), part)

    def test_a_perfect_tense(self):
        self.assertEqual("The tool opened the file", applied("The tool has opened the file"))
        self.assertEqual("opened the file", applied("has opened the file"))
        self.assertEqual("The tool made the file", applied("The tool has made the file"))
        self.assertEqual("The tool opened", applied("The tool has opened"))
        for part in (
            "The tool has embed the file",
            "The tool has open the file",
            "The tool has chunked the file",
            "The tool will have opened the file",
            "`x has opened the` file",
            "The tool has opened files",
        ):
            self.assertEqual([], ste_fix.candidates(part), part)

    def test_a_semicolon(self):
        self.assertEqual(
            "The tool reads the file. It writes the line", applied("The tool reads the file; it writes the line")
        )
        for part in (
            "The x = 1 here; it writes the line",
            "Tool reads; it writes the line",
            "The tool reads the file; zzzq writes the line",
        ):
            self.assertEqual([], ste_fix.candidates(part), part)


class TheRegions(unittest.TestCase):
    def test_a_page(self):
        lines = ["Prose here.", "```", "code", "```", "", "# Heading", "| a |", "<div>", "    code", "More prose."]
        self.assertEqual([(0, 0, 11), (9, 0, 11)], ste_fix.regions("a.md", lines))

    def test_a_source_file(self):
        lines = [
            "/* A block comment that opens here",
            " * and goes on here",
            "   and here with no star",
            " */",
            "int x; /* a trailing note */",
            "int y; // a line note",
            "/* one line */",
        ]
        self.assertEqual(
            [(0, 3, 34), (1, 3, 19), (2, 0, 24), (3, 0, 1), (4, 9, 26), (5, 10, 21), (6, 3, 12)],
            ste_fix.regions("a.c", lines),
        )
        lines = ["# a hash comment", "x = 1  # a note", '"""A docstring.', "", "The body.", '"""', 'y = """text"""']
        self.assertEqual([(0, 2, 16), (2, 3, 15), (4, 0, 9), (5, 3, 3)], ste_fix.regions("a.py", lines))
        self.assertEqual([], ste_fix.regions("a.tex", ["\\section{A title}"]))


class TheRepairs(unittest.TestCase):
    def test_the_count_and_the_repair_of_a_file(self):
        self.assertEqual({}, ste_fix.count("a.md", ["The tool reads the file."]))
        self.assertEqual({"passive": 1}, ste_fix.count("a.md", ["The file is opened."]))
        self.assertEqual({"ste tense": 1}, ste_fix.count("a.c", ["// The tool has opened the file."]))
        lines = ["// The tool has opened the file.", "// The tool reads the file; it writes the line.", "int x;"]
        fixed, made = ste_fix.repaired("a.c", lines)
        self.assertEqual(1, made)
        self.assertEqual(["// The tool opened the file.", lines[1], "int x;"], fixed)

    def test_the_files_to_repair(self):
        tree = fresh("targets")
        for name in ("a.c", "b.md", "c.tex", "docs/d.md"):
            write(os.path.join(tree, name), "x\n")
        prose = os.path.join(tree, "prose.tsv")
        write(prose, "a.c\t3\nb.md\t1\nc.tex\t1\ngone.c\t1\n")
        ste = os.path.join(tree, "ste.tsv")
        write(ste, "docs/d.md\t2\n")
        with Patched(ste_fix, PROSE_RATCHET=prose, STE_RATCHET=ste, REPOSITORY=tree):
            found = [os.path.relpath(one, tree).replace("\\", "/") for one in ste_fix.targets([])]
            self.assertEqual(["a.c", "docs/d.md"], found)
        with Patched(ste_fix, PROSE_RATCHET=os.path.join(tree, "none.tsv"), STE_RATCHET=ste, REPOSITORY=tree):
            self.assertEqual(1, len(ste_fix.targets([])))
        self.assertEqual([os.path.abspath("x.c")], ste_fix.targets(["x.c"]))

    def test_a_run(self):
        tree = fresh("run")
        fix = os.path.join(tree, "fix.c")
        write(fix, "// The tool has opened the file.\r\nint x;\r\n")
        clean = os.path.join(tree, "clean.c")
        write(clean, "// The tool reads the file.\nint x;\n")
        other = os.path.join(tree, "other.c")
        with open(other, "wb") as handle:
            handle.write(b"// \xff\xfe\n")
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        with Patched(ste_fix, REPOSITORY=tree), contextlib.redirect_stdout(out):
            self.assertEqual(0, ste_fix.main(["ste_fix.py", fix, clean, other]))
            self.assertEqual(0, ste_fix.main(["ste_fix.py", "--write", fix]))
        out.flush()
        text = out.buffer.getvalue().decode("utf-8")
        self.assertIn("    1  fix.c", text)
        self.assertIn("other.c is not UTF-8", text)
        self.assertIn("1 changes, nothing written: give --write to write them", text)
        self.assertIn("1 changes\n", text.replace("\r\n", "\n"))
        with open(fix, "rb") as handle:
            self.assertEqual(b"// The tool opened the file.\r\nint x;\r\n", handle.read())

    def test_the_program(self):
        tree = fresh("program")
        clean = os.path.join(tree, "clean.c")
        write(clean, "// The tool reads the file.\n")
        done = subprocess.run([sys.executable, os.path.join(HERE, "ste_fix.py"), clean], capture_output=True, text=True)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("0 changes", done.stdout)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
