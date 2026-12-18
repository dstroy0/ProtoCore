#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for harness.py.

Usage: python tools/test_harness.py

Stand-ins replace git, the process runner and the PATH lookup. Thus no test changes the git
config or starts a program. The scripts that run_py runs are under build/test_harness/.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, ROOT)

from tools import harness  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_harness")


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


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def said(call, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = call(*args)
    return result, out.getvalue(), err.getvalue()


def main(*argv):
    return said(harness.main, list(argv))


class RunPy(unittest.TestCase):
    def test_each_exit(self):
        where = fresh("run_py")
        put(os.path.join(where, "sibling.py"), "VALUE = 5\n")
        cases = {
            "falls_off.py": ("import sibling\nimport sys\nprint(sibling.VALUE, sys.argv[1:])\n", 0, "5 ['a']\n", ""),
            "none.py": ("raise SystemExit(None)\n", 0, "", ""),
            "code.py": ("raise SystemExit(3)\n", 3, "", ""),
            "text.py": ("raise SystemExit('broke')\n", 1, "", "broke\n"),
        }
        before_argv, before_path = sys.argv, list(sys.path)
        for name, (body, code, out, err) in cases.items():
            path = put(os.path.join(where, name), body)
            self.assertEqual((code, out, err), said(harness.run_py, path, ["a"]), name)
            self.assertIs(before_argv, sys.argv)
            self.assertEqual(before_path, sys.path)


class Programs(unittest.TestCase):
    def test_find_bash(self):
        for which, git_bash, want in (
            (r"C:\Program Files\Git\usr\bin\bash.exe", False, r"C:\Program Files\Git\usr\bin\bash.exe"),
            (r"C:\Windows\System32\bash.exe", True, "GIT"),
            (r"C:/Windows/system32/bash.exe", False, r"C:/Windows/system32/bash.exe"),
            (None, False, None),
        ):
            gb = put(os.path.join(fresh("bash"), "bash.exe")) if git_bash else os.path.join(WORK, "absent.exe")
            with patched(harness.shutil, which=lambda name, w=which: w), patched(harness, GIT_BASH=gb):
                self.assertEqual(gb if want == "GIT" else want, harness.find_bash())

    def test_run_exe_and_run_tool(self):
        ran = []

        def run_process(cmd, cwd):
            ran.append(cmd)
            return types.SimpleNamespace(returncode=6)

        on_path = {"node": "/bin/node"}
        with (
            patched(harness.shutil, which=on_path.get),
            patched(harness.subprocess, run=run_process),
            patched(harness, find_bash=lambda: "/bin/bash", run_py=lambda path, argv: ran.append((path, argv)) or 0),
        ):
            self.assertEqual(
                (127, "", "nope is not on PATH, and tools/harness.py needs it: get it\n"),
                said(harness.run_exe, "nope", "get it", harness.__file__, []),
            )
            self.assertEqual(6, harness.run_exe("node", "", "x.cjs", ["a"]))
            tool = harness.tool_entry(None, "u", "h")
            tool.fn = lambda rest: len(rest)
            self.assertEqual(2, harness.run_tool(tool, ["a", "b"]))
            missing = harness.tool_entry("tools/absent.py", "u", "h")
            self.assertEqual(
                (2, "", "missing: tools/absent.py (the table names it, the tree does not have it)\n"),
                said(harness.run_tool, missing, []),
            )
            self.assertEqual(0, harness.run_tool(harness.tool_entry("tools/harness.py", "u", "h", ["--x"]), ["y"]))
            node = harness.run_tool(
                harness.tool_entry("tools/ci_tooling/assets/render_theme_previews.cjs", "u", "h"), []
            )
            bash = harness.run_tool(harness.tool_entry("tools/git-hooks/merge_dependabot.sh", "u", "h"), ["z"])
            run = harness.group_runner({"t": tool})(types.SimpleNamespace(name="t", rest=["q"]))
        self.assertEqual((6, 6, 1), (node, bash, run))
        self.assertEqual(["/bin/node", "x.cjs", "a"], ran[0])
        self.assertEqual((os.path.join(ROOT, "tools", "harness.py"), ["--x", "y"]), ran[1])
        self.assertEqual(
            ["/bin/node", os.path.join(ROOT, "tools", "ci_tooling", "assets", "render_theme_previews.cjs")], ran[2]
        )
        self.assertEqual(["/bin/bash", os.path.join(ROOT, "tools", "git-hooks", "merge_dependabot.sh"), "z"], ran[3])


class Hooks(unittest.TestCase):
    def git(self, now, set_code=0):
        calls = []

        def git(*args):
            calls.append(args)
            if len(args) == 2:
                return types.SimpleNamespace(stdout=now + "\n", returncode=0, stderr="")
            return types.SimpleNamespace(stdout="", returncode=set_code, stderr="denied\n")

        return calls, git

    def test_install(self):
        calls, git = self.git(harness.HOOKS_PATH)
        with patched(harness, git=git):
            self.assertEqual(
                (0, "core.hooksPath is already tools/git-hooks\n", ""), said(harness.cmd_hooks_install, [])
            )
        self.assertEqual([("config", "core.hooksPath")], calls)
        calls, git = self.git("")
        with patched(harness, git=git):
            self.assertEqual(
                (0, "core.hooksPath: (unset) -> tools/git-hooks\n", ""), said(harness.cmd_hooks_install, [])
            )
        self.assertEqual(("config", "core.hooksPath", "tools/git-hooks"), calls[1])
        calls, git = self.git(".git/hooks", set_code=5)
        with patched(harness, git=git):
            self.assertEqual((5, "", "denied\n"), said(harness.cmd_hooks_install, []))

    def test_status(self):
        for now, tail in (("", "\nnot installed: harness.py hooks install\n"), (harness.HOOKS_PATH, "")):
            calls, git = self.git(now)
            with patched(harness, git=git):
                code, out, err = said(harness.cmd_hooks_status, [])
            self.assertEqual(0, code)
            self.assertTrue(out.endswith("executable\n" + tail), out)
            self.assertIn("  pre-commit ", out)
        self.assertTrue(out.startswith("core.hooksPath = tools/git-hooks\n"))

    def test_git_runs_in_the_repo(self):
        self.assertEqual(0, harness.git("rev-parse", "--show-toplevel").returncode)


class TheInventory(unittest.TestCase):
    def test_first_line_of_a_file_that_does_not_parse(self):
        self.assertEqual("A header comment.", harness.first_line("x.py", "# A header comment.\ndef (:\n"))

    def test_inventory_skips_a_missing_or_empty_directory(self):
        empty = fresh("empty")
        put(os.path.join(empty, "notes.txt"))
        dirs = [("build/test_harness/absent", "A", "", ""), ("build/test_harness/empty", "E", "", "")]
        dirs.append(("tools/git-hooks", "Hooks", "", ""))
        with patched(harness, DIRS=dirs):
            found = harness.inventory()
        self.assertEqual(["tools/git-hooks"], [rel for rel, *_ in found])

    def test_doc_gen_check_on_the_tree(self):
        self.assertEqual(0, said(harness.doc_gen, True)[0])
        self.assertEqual(0, main("doc", "gen", "--check")[0])


class TheCommands(unittest.TestCase):
    def test_list(self):
        self.assertEqual(2, main("list", "nope")[0])
        self.assertIn("no such group: nope (groups: convert edit", main("list", "nope")[2])
        code, out, err = main("list", "hooks")
        self.assertEqual(0, code)
        self.assertTrue(out.startswith("  " + harness.HOOKS["commit"].usage))
        code, out, err = main("list")
        self.assertIn("  install      (this file)", out)
        self.assertTrue(
            out.endswith("`harness.py list --all` prints every file under tools/, derived from the code.\n")
        )
        code, out, err = main("list", "--all")
        self.assertIn("  W test_harness.py ", out)
        self.assertNotIn("list --all` prints", out)

    def test_ci_and_selftest(self):
        ran = []
        with patched(harness, run_py=lambda path, argv: ran.append((path, argv)) or (1 if "nsmap" in path else 0)):
            self.assertEqual(0, main("ci")[0])
            self.assertEqual(0, main("ci", "list")[0])
            self.assertEqual(
                (2, "", "unknown self-test: nope (have: %s)\n" % " ".join(harness.SELFTESTS)), main("selftest", "nope")
            )
            code, out, err = main("selftest", "readclean", "nsmap")
            self.assertEqual(
                (1, "\n=== tools/dev_env/readclean_test.py\nok   readclean\n"),
                (code, out[: out.index("\n=== tools/dev_env/n")]),
            )
            self.assertTrue(out.endswith("FAIL nsmap\n"))
            code = main("selftest")[0]
        ci_py = os.path.join(ROOT, "tools", "ci_tooling", "ci.py")
        self.assertEqual([(ci_py, ["help"]), (ci_py, ["list"])], ran[:2])
        self.assertEqual(1, code)
        self.assertEqual(len(harness.SELFTESTS), len(ran) - 4)

    def test_help(self):
        self.assertEqual((2, "", "no such command: nope (try `harness.py help`)\n"), main("help", "nope"))
        code, out, err = main("help", "doc")
        self.assertEqual(0, code)
        self.assertIn("### harness.py doc gen", out)
        code, out, err = main("help", "list")
        self.assertNotIn("###", out)
        code, out, err = main("help")
        self.assertTrue(out.startswith("harness.py - the one entry point for tools/."))
        self.assertIn("  ### harness.py doc gen", out)
        self.assertIn("### harness.py selftest", out)

    def test_it_runs_as_main(self):
        old = sys.argv
        sys.argv = ["harness.py", "list", "hooks"]
        try:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
                runpy.run_path(harness.__file__, run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
