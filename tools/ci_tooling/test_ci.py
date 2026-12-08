#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for ci.py, the one entry point of each CI operation.
#
#   Usage:  python tools/ci_tooling/test_ci.py
#
# The tests run ci.py in this process, as the workflows run it. One test runs the guards that the Format Code workflow
# runs, over this tree. Each guard must pass, as it must pass in CI.

import contextlib
import io
import os
import runpy
import shutil
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling import ci

TABLES = (ci.GEN, ci.CHECK, ci.COV, ci.SONAR)
WORK = os.path.join(ROOT, "build", "test_ci")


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


def run(*argv):
    """The exit status of ci.py with these arguments, and the text that it printed."""
    text = io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        parsed = ci.build_parser().parse_args(list(argv))
        status = parsed.fn(parsed)
    return status, text.getvalue()


class EachTableNamesAModule(unittest.TestCase):
    def test_each_module_is_on_disk(self):
        for table in TABLES:
            for name, suffix in table.items():
                path = os.path.join(HERE, *suffix.split(".")) + ".py"
                self.assertTrue(os.path.isfile(path), "%s names %s, and %s is absent" % (name, suffix, path))

    def test_each_default_name_is_in_its_table(self):
        self.assertLessEqual(set(ci.GEN_DEFAULT), set(ci.GEN))
        self.assertLessEqual(set(ci.CHECK_DEFAULT), set(ci.CHECK))
        self.assertLessEqual(set(ci.CHECK_ARGS), set(ci.CHECK))
        self.assertLessEqual(set(ci.BASELINE_ARGS), set(ci.CHECK))
        self.assertLessEqual(set(ci.BASELINE_DEFAULT), set(ci.BASELINE_ARGS))

    def test_no_default_name_occurs_twice(self):
        self.assertEqual(len(ci.GEN_DEFAULT), len(set(ci.GEN_DEFAULT)))
        self.assertEqual(len(ci.CHECK_DEFAULT), len(set(ci.CHECK_DEFAULT)))


class TheParserDispatches(unittest.TestCase):
    def test_list_prints_each_module(self):
        status, text = run("list")
        self.assertEqual(status, 0)
        for table in TABLES:
            for suffix in table.values():
                self.assertIn(suffix, text)

    def test_help_prints_each_command(self):
        status, text = run("help")
        self.assertEqual(status, 0)
        for command in ("list", "help", "gen", "check", "baseline", "cov", "sonar", "fmt"):
            self.assertIn("### ci.py %s" % command, text)

    def test_help_of_one_command(self):
        status, text = run("help", "fmt")
        self.assertEqual(status, 0)
        self.assertIn("shfmt", text)

    def test_help_of_an_unknown_command_is_2(self):
        status, text = run("help", "no_such_command")
        self.assertEqual(status, 2)
        self.assertIn("no such command: no_such_command", text)

    def test_an_unknown_guard_is_2(self):
        status, text = run("check", "no_such_guard")
        self.assertEqual(status, 2)
        self.assertIn("unknown: no_such_guard", text)

    def test_an_unknown_name_does_not_stop_the_next_one(self):
        status, text = run("check", "no_such_guard", "frame_specs")
        self.assertEqual(status, 2)
        self.assertIn("ok   frame_specs", text)


class TheModuleRunner(unittest.TestCase):
    def outcome(self, *effect):
        seen = []

        def run_module(mod, run_name):
            seen.append((mod, run_name, list(sys.argv)))
            if effect:
                raise SystemExit(*effect)

        err = io.StringIO()
        before = sys.argv
        with patched(ci.runpy, run_module=run_module), contextlib.redirect_stderr(err):
            code = ci.run_module("check.check_docs", ["--x"])
        self.assertIs(before, sys.argv)
        self.assertEqual([("tools.ci_tooling.check.check_docs", "__main__", ["check_docs", "--x"])], seen)
        return code, err.getvalue()

    def test_each_exit(self):
        self.assertEqual((0, ""), self.outcome())
        self.assertEqual((0, ""), self.outcome(None))
        self.assertEqual((0, ""), self.outcome(0))
        self.assertEqual((3, ""), self.outcome(3))
        self.assertEqual((1, "a message\n"), self.outcome("a message"))


class EachCommandDispatches(unittest.TestCase):
    def calls(self, *argv, code=0):
        seen = []

        def run_module(suffix, args):
            seen.append((suffix, args))
            return code

        with patched(ci, run_module=run_module):
            status, text = run(*argv)
        return status, text, seen

    def test_gen(self):
        status, text, seen = self.calls("gen", "configurator", "--check")
        self.assertEqual((0, "ok   configurator\n", [("generate.gen_configurator", ["--check"])]), (status, text, seen))
        status, text, seen = self.calls("gen", code=4)
        self.assertEqual(4, status)
        self.assertEqual([ci.GEN[n] for n in ci.GEN_DEFAULT], [s for s, _ in seen])
        self.assertIn("FAIL features_page", text)

    def test_check_takes_the_flags_of_the_workflow(self):
        status, text, seen = self.calls("check", "src_banned", "docs")
        self.assertEqual([("check.check_src_banned", ["--all"]), ("check.check_docs", [])], seen)

    def test_baseline(self):
        status, text, seen = self.calls("baseline", "symbols", "docs")
        self.assertEqual((2, []), (status, seen))
        self.assertIn("not a ratcheted guard: docs (ratcheted: comments null_ctx owned_context", text)
        status, text, seen = self.calls("baseline")
        self.assertEqual(
            [("check.check_owned_context", ["--baseline"]), ("check.check_src_banned", ["--all", "--baseline"])], seen
        )
        status, text, seen = self.calls("baseline", "comments")
        self.assertEqual([("check.check_comments", ["--save"])], seen)

    def test_cov_and_sonar(self):
        self.assertEqual([("coverage.covmap", ["--x", "y"])], self.calls("cov", "map", "--x", "y")[2])
        self.assertEqual([("sonar.merge_compiledb", [])], self.calls("sonar", "merge")[2])


class TheFileLists(unittest.TestCase):
    def test_submodules_and_sources(self):
        where = fresh("files")
        with patched(ci, ROOT=where):
            self.assertEqual(set(), ci.submodule_dirs())
            put(os.path.join(where, ".gitmodules"), '[submodule "a"]\n\tpath = include/sub\n  path=lib/two\n')
            self.assertEqual(
                {os.path.normpath(os.path.join(where, p)) for p in ("include/sub", "lib/two")}, ci.submodule_dirs()
            )
            for rel in (
                "a.c",
                "src/b.h",
                "src/c.cpp",
                "ex/d.ino",
                "src/build_opt.h",
                "notes.txt",
                ".hidden/e.c",
                "managed_components/f.c",
                "include/sub/g.c",
                "include/own.h",
            ):
                put(os.path.join(where, rel))
            found = sorted(os.path.relpath(p, where).replace(os.sep, "/") for p in ci.source_files())
        self.assertEqual(["a.c", "ex/d.ino", "include/own.h", "src/b.h", "src/c.cpp"], found)

    def test_tracked(self):
        self.assertEqual(
            ["tools/ci_tooling/ci.py", "tools/ci_tooling/test_ci.py"], ci.tracked("tools/ci_tooling/*ci.py")
        )


class TheFormatters(unittest.TestCase):
    def fmt(self, *argv, tools=("clang-format", "npx", "shfmt"), code=0, py=("a.py",), sh=("a.sh",)):
        seen = []

        def which(name):
            return "/bin/" + name if name in tools else None

        def run_process(cmd, cwd, capture_output=False, text=False):
            seen.append(cmd)
            return types.SimpleNamespace(returncode=code, stdout="out ", stderr="err")

        def tracked(glob):
            return list({"*.py": py, "*.sh": sh}[glob])

        out = io.StringIO()
        with (
            patched(ci.shutil, which=which),
            patched(ci.subprocess, run=run_process),
            patched(ci, tracked=tracked, source_files=lambda: ["f%d.c" % k for k in range(250)]),
            contextlib.redirect_stdout(out),
        ):
            status = ci.main(["fmt", *argv])
        return status, out.getvalue(), seen

    def test_check_mode_passes(self):
        status, text, seen = self.fmt("--check")
        self.assertEqual(0, status)
        self.assertEqual(
            "ok   clang-format (250 files)\nok   Prettier\nok   black (1 files)\nok   shfmt (%d files)\n"
            % (1 + len(ci.HOOKS)),
            text,
        )
        self.assertEqual([200, 50], [len(c) - 4 for c in seen[:2]])
        self.assertEqual(["/bin/clang-format", "--style=file", "--dry-run", "--Werror"], seen[0][:4])
        self.assertEqual(["/bin/npx", "prettier@3.9.6", "--check", ci.PRETTIER_GLOB], seen[2])
        self.assertEqual([sys.executable, "-m", "black", "--check", "--diff", "a.py"], seen[3])
        self.assertEqual(["/bin/shfmt", "-i", "4", "-ci", "-d", "a.sh"], seen[4][:6])

    def test_write_mode_fails(self):
        status, text, seen = self.fmt(code=1)
        self.assertEqual(1, status)
        self.assertEqual(
            [
                "FAIL clang-format (250 files)",
                "FAIL Prettier",
                "out",
                "FAIL black (1 files)",
                "out err",
                "FAIL shfmt (%d files)" % (1 + len(ci.HOOKS)),
                "out err",
            ],
            text.splitlines(),
        )
        self.assertEqual(["-i", "f0.c"], seen[0][2:4])
        self.assertEqual("--write", seen[2][2])
        self.assertEqual([sys.executable, "-m", "black", "a.py"], seen[3])
        self.assertEqual("-w", seen[4][4])

    def test_no_tool_and_no_file(self):
        with patched(ci, ROOT=fresh("no_hooks")):
            status, text, seen = self.fmt(tools=(), py=(), sh=())
        self.assertEqual((1, []), (status, seen))
        self.assertEqual(
            [
                "FAIL clang-format not on PATH",
                "skip Prettier (npx not on PATH)",
                "skip shfmt (not on PATH: winget install mvdan.shfmt, or go install mvdan.cc/sh/v3/cmd/shfmt@latest)",
            ],
            text.splitlines(),
        )
        with patched(ci, ROOT=fresh("no_hooks")):
            status, text, seen = self.fmt(tools=("shfmt",), py=(), sh=())
        self.assertEqual((1, []), (status, seen))
        self.assertNotIn("shfmt", text)


class TheProgram(unittest.TestCase):
    def test_it_runs_as_main(self):
        # The program puts the repo on the path when the path does not hold it.
        old_argv, old_path = sys.argv, sys.path[:]
        for path in ([p for p in sys.path if p != ROOT], [ROOT] + sys.path):
            sys.argv = ["ci.py", "list"]
            sys.path[:] = path
            try:
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
                    runpy.run_path(ci.__file__, run_name="__main__")
                self.assertIn(ROOT, sys.path)
            finally:
                sys.argv, sys.path[:] = old_argv, old_path
            self.assertEqual(0, stop.exception.code)


class TheTreePassesEachGuardThatCiRuns(unittest.TestCase):
    def test_check(self):
        status, text = run("check")
        self.assertEqual(status, 0, text[-4000:])
        for name in ci.CHECK_DEFAULT:
            self.assertIn("ok   %s" % name, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
