#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_suites, which audits and writes the suite declarations under test/unit and test/env.
#
#   Usage:  python tools/ci_tooling/build/test_gen_suites.py
#
# Each test makes a small test/ tree under build/test_gen_suites/ and points the module at it. The tracked files do
# not change.

import contextlib
import io
import os
import runpy
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import gen_suites as gs

WORK = os.path.join(ROOT, "build", "test_gen_suites")


@contextlib.contextmanager
def patched(owner, **values):
    old = {name: getattr(owner, name) for name in values}
    for name, value in values.items():
        setattr(owner, name, value)
    try:
        yield
    finally:
        for name, value in old.items():
            setattr(owner, name, value)


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args)
    return result, out.getvalue(), err.getvalue()


def put(root, path, text=""):
    full = os.path.join(root, *path.split("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return full


def suite_tree(name):
    """A test/ tree with two suites under unit/net, one suite with its own main, and no env/ tree."""
    test = os.path.join(WORK, name, "test")
    shutil.rmtree(os.path.dirname(test), ignore_errors=True)
    put(test, "unit/net/test_a/test_a.c", "void test(void) {}\n")
    put(test, "unit/net/test_a/fixture.c")
    put(test, "unit/net/test_a/unity_runner.c", "int main(void) { return 0; }\n")
    put(test, "unit/net/test_a/nested/test_inner/x.c")
    put(test, "unit/net/test_b/test_b.c", "int main(void) { return 0; }\n")
    put(test, "unit/net/notes.txt")
    put(test, "unit/net/test_empty/readme.md")
    put(test, "unit/other/data.txt")
    return test


class TheParts(unittest.TestCase):
    def test_decl_calls_reads_each_call(self):
        text = "protocore_add_suite(unit/a\n  SOURCES\n    a.c\n)\nx\nprotocore_add_suite(unit/b OWN_MAIN\n)\n"
        self.assertEqual([("unit/a", "\n  SOURCES\n    a.c"), ("unit/b", " OWN_MAIN")], gs.decl_calls(text))
        self.assertEqual([("unit/a", "")], gs.decl_calls("protocore_add_suite(unit/a\n)\nprotocore_add_suite(unit/c\n"))
        self.assertEqual([], gs.decl_calls("protocore_add_suite("))

    def test_the_texts_of_a_suite_and_a_descent(self):
        text = gs.suite_text("unit/net/test_b", {"sources": ["test_b.c"], "own_main": True})
        self.assertIn("# test_b: test_b.c.\n# Writes its own main(). Thus it takes no generated Unity runner.\n", text)
        self.assertIn("protocore_add_suite(unit/net/test_b\n  OWN_MAIN\n  SOURCES\n    test_b.c\n)\n", text)
        text = gs.suite_text("unit/a", {"sources": ["a.c", "b.c"], "own_main": False})
        self.assertIn("# a: a.c, b.c, plus the generated Unity runner.\n", text)
        self.assertNotIn("OWN_MAIN", text)
        self.assertTrue(gs.descent_text(["x", "y"]).endswith("add_subdirectory(x)\nadd_subdirectory(y)\n"))

    def test_rel_takes_a_base(self):
        self.assertEqual("b/c", gs.rel(os.path.join("a", "b", "c"), "a"))


class TheTree(unittest.TestCase):
    def setUp(self):
        self.test = suite_tree(self.id().rsplit(".", 1)[-1])
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gs, TEST=self.test))

    def tearDown(self):
        self.stack.close()

    def test_discover_finds_each_suite_and_each_lead(self):
        suites, leads = gs.discover()
        self.assertEqual(
            {
                "unit/net/test_a": {"sources": ["fixture.c", "test_a.c"], "own_main": False},
                "unit/net/test_b": {"sources": ["test_b.c"], "own_main": True},
            },
            suites,
        )
        self.assertEqual({"unit", "unit/net"}, leads)

    def test_wanted_skips_a_lead_with_no_children(self):
        suites, leads = gs.discover()
        want = gs.wanted(suites, leads | {"unit/other"})
        self.assertEqual({"unit", "unit/net", "unit/net/test_a", "unit/net/test_b"}, set(want))
        self.assertEqual(gs.descent_text(["test_a", "test_b"]), want["unit/net"])

    def test_write_then_audit_agrees(self):
        self.assertEqual(
            (0, "wrote 4 of 4 CMakeLists.txt under test/unit and test/env (2 suites, 2 descents)\n", ""), said(gs.write)
        )
        self.assertEqual("wrote 0 of 4", said(gs.write)[1][:12])
        code, out, err = said(gs.audit, True)
        self.assertEqual((0, ""), (code, err))
        self.assertIn("suites on disk              : 2\n", out)
        decls, descents = gs.declared()
        self.assertEqual({"fixture.c", "test_a.c"}, set(decls["unit/net/test_a"]["sources"]))
        self.assertEqual(["test_a", "test_b"], descents["unit/net"])

    def test_audit_names_each_disagreement(self):
        said(gs.write)
        put(self.test, "unit/net/test_c/test_c.c")
        put(
            self.test,
            "unit/net/test_a/CMakeLists.txt",
            "protocore_add_suite(unit/net/test_a\n  OWN_MAIN\n  SOURCES\n    test_a.c\n)\n",
        )
        put(
            self.test,
            "unit/net/test_b/CMakeLists.txt",
            "protocore_add_suite(unit/net/test_b\n)\nprotocore_add_suite(unit/gone\n)\n",
        )
        os.remove(os.path.join(self.test, "unit", "CMakeLists.txt"))
        code, out, err = said(gs.audit, True)
        self.assertEqual(1, code)
        self.assertIn("9 suite declaration(s) disagree with the tree", err)
        for row in (
            "no declaration         unit/net/test_c",
            "declared, no directory unit/gone",
            "path                   unit/gone                                      is declared in unit/net/test_b",
            "sources                unit/net/test_a                                declares ['test_a.c'], the directory "
            "holds ['fixture.c', 'test_a.c']",
            "own_main               unit/net/test_a                                declares OWN_MAIN and no source defines",
            "own_main               unit/net/test_b                                defines main() and does not declare",
            "descent                unit                                           has no CMakeLists.txt; 1 child",
            "descent                unit/net                                       does not descend into test_c",
        ):
            self.assertIn(row, out)
        code, _, err = said(gs.audit, False)
        self.assertEqual((0, ""), (code, err))

    def test_a_lead_with_no_child_suites_needs_no_descent(self):
        said(gs.write)
        suites, leads = gs.discover()
        put(self.test, "spare/data.txt")
        with patched(gs, discover=lambda: (suites, leads | {"spare"})):
            code, out, err = said(gs.audit, True)
        self.assertEqual((0, ""), (code, err))
        self.assertIn("  descent missing           : 0\n", out)

    def test_a_missing_tree_is_no_suites(self):
        shutil.rmtree(os.path.join(self.test, "unit"))
        self.assertEqual(({}, set()), gs.discover())
        self.assertEqual(({}, {}), gs.declared())


class TheMain(unittest.TestCase):
    def setUp(self):
        self.test = suite_tree(self.id().rsplit(".", 1)[-1])
        self.argv = sys.argv

    def tearDown(self):
        sys.argv = self.argv

    def main(self, *argv):
        sys.argv = ["gen_suites", *argv]
        with patched(gs, TEST=self.test):
            return said(gs.main)

    def test_write_and_check(self):
        self.assertEqual(1, self.main("--check")[0])
        self.assertEqual(0, self.main("--write")[0])
        self.assertEqual(0, self.main("--check")[0])

    def test_the_tree_agrees_and_the_script_runs_as_main(self):
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "gen_suites.py"), "--check"], capture_output=True, text=True
        )
        self.assertEqual((0, ""), (run.returncode, run.stderr))
        sys.argv = ["gen_suites"]
        with self.assertRaises(SystemExit) as stopped, contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(os.path.join(HERE, "gen_suites.py"), run_name="__main__")
        self.assertEqual(0, stopped.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
