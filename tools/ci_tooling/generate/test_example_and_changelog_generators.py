#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_build_opt and decorate_changelog.

Usage: python tools/ci_tooling/generate/test_example_and_changelog_generators.py

Each test points a tool at a small tree under build/test_example_and_changelog_generators/. The
tracked files do not change.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import decorate_changelog as dc
from tools.ci_tooling.generate import gen_build_opt as gbo

WORK = os.path.join(ROOT, "build", "test_example_and_changelog_generators")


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


@contextlib.contextmanager
def argv(*args):
    old = sys.argv
    sys.argv = ["tool", *args]
    try:
        yield
    finally:
        sys.argv = old


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args)
    return result, out.getvalue(), err.getvalue()


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


README = 'pio ci --project-option="build_flags=-DPROTOCORE_ENABLE_A=1 -Wall -DMAX_CONNS=2"\nbuild_flags=-DLATER"\n'


class TheBuildOpt(unittest.TestCase):
    def setUp(self):
        self.root = fresh(self.id().rsplit(".", 1)[-1])
        self.ex = os.path.join(self.root, "examples")
        put(os.path.join(self.ex, "Flags", "Flags.ino"), "")
        put(os.path.join(self.ex, "Flags", "README.md"), README)
        put(os.path.join(self.ex, "Plain", "Plain.ino"), "")
        put(os.path.join(self.ex, "Plain", "README.md"), "no flags here\n")
        put(os.path.join(self.ex, "Plain", "build_opt.h"), "-DOLD\n")
        put(os.path.join(self.ex, "Bare", "Bare.ino"), "")
        put(os.path.join(self.ex, "Idf", "managed_components", "x", "x.ino"), "")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gbo, ROOT=self.root, EX=self.ex))

    def tearDown(self):
        self.stack.close()

    def test_flags_and_wanted(self):
        self.assertEqual(["-DPROTOCORE_ENABLE_A=1", "-DMAX_CONNS=2"], gbo.flags_for(os.path.join(self.ex, "Flags")))
        self.assertEqual([], gbo.flags_for(os.path.join(self.ex, "Bare")))
        self.assertEqual([], gbo.flags_for(os.path.join(self.ex, "Plain")))
        want = gbo.wanted()
        lto = "-flto=auto\n-ffat-lto-objects\n"
        texts = {"Flags": "-DPROTOCORE_ENABLE_A=1\n-DMAX_CONNS=2\n" + lto, "Plain": lto, "Bare": lto}
        opts = {os.path.join(self.ex, name, "build_opt.h"): text for name, text in texts.items()}
        specs = {os.path.join(self.ex, name, "protocore_lto.specs"): gbo.LTO_SPECS for name in texts}
        self.assertEqual({**opts, **specs}, want)

    def state_connections(self):
        for name in ("Plain", "Bare"):
            put(os.path.join(self.ex, name, "README.md"), 'build_flags=-DMAX_CONNS=4"\n')

    def test_an_example_with_no_connection_count_stops_the_tool(self):
        for args in ((), ("--check",)):
            out = io.StringIO()
            with argv(*args), contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stopped:
                gbo.main()
            self.assertEqual(1, stopped.exception.code)
            self.assertIn("no -DMAX_CONNS=N", out.getvalue())
            self.assertIn("examples/Plain\n", out.getvalue())
            self.assertIn("examples/Bare\n", out.getvalue())
            self.assertNotIn("examples/Flags\n", out.getvalue())

    def test_check_write_and_check_again(self):
        self.state_connections()
        with argv("--check"), self.assertRaises(SystemExit) as stopped:
            _, out, _ = said(gbo.main)
        self.assertEqual(1, stopped.exception.code)
        with argv():
            self.assertEqual((None, "build_opt.h: wrote 6 files\n", ""), said(gbo.main))
        flags = os.path.join(self.ex, "Flags", "build_opt.h")
        self.assertEqual("-DPROTOCORE_ENABLE_A=1\n-DMAX_CONNS=2\n-flto=auto\n-ffat-lto-objects\n", read(flags))
        plain = read(os.path.join(self.ex, "Plain", "build_opt.h"))
        self.assertEqual("-DMAX_CONNS=4\n-flto=auto\n-ffat-lto-objects\n", plain)
        put(flags, read(flags).replace("\n", "\r\n"))
        with argv("--check"):
            self.assertEqual((None, "build_opt.h files up to date\n", ""), said(gbo.main))

    def test_check_names_each_stale_file(self):
        self.state_connections()
        out = io.StringIO()
        with argv("--check"), contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            gbo.main()
        self.assertIn("build_opt.h out of date", out.getvalue())
        self.assertIn("examples/Flags/build_opt.h", out.getvalue())
        self.assertIn("examples/Plain/build_opt.h", out.getvalue())


CHANGELOG = """# Changelog

## [Unreleased]

- new

## [1.1.0] - 2026-02-01

### Added

- thing

## [1.0.0] - 2026-01-01

<details>
<summary><b>done</b></summary>

kept

</details>
"""


class TheChangelog(unittest.TestCase):
    def setUp(self):
        self.path = put(os.path.join(fresh(self.id().rsplit(".", 1)[-1]), "CHANGELOG.md"), CHANGELOG)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(dc, changelog_path=self.path))

    def tearDown(self):
        self.stack.close()

    def test_wrap_all_between(self):
        text = "# T\n## A\nbody a\n## B\nbody b"
        wrapped = dc.wrap_all_between(text, r"(?m)^## (\w)$", r"(?m)^## ", lambda h: "S " + h)
        self.assertIn("## A\n\n<details>\n<summary><b>S A</b></summary>\n\nbody a\n\n</details>\n\n## B", wrapped)
        self.assertTrue(wrapped.endswith("<summary><b>S B</b></summary>\n\nbody b\n\n</details>\n\n"))
        whole = dc.wrap_all_between("## X\nbody", r"(?m)^## X$", r"(?m)^## ", lambda h: h)
        self.assertIn("<summary><b>## X</b></summary>", whole)

    def test_headings_to_html(self):
        self.assertEqual("a\n<h3>Added</h3>\n- x", dc.headings_to_html("a\n### Added  \n\n\n- x"))
        self.assertEqual("<h2>End</h2>", dc.headings_to_html("## End \n\n"))
        self.assertEqual("no heading", dc.headings_to_html("no heading"))
        self.assertEqual(
            "<details>\n<h3>In</h3>\nx</details>\n### Out\n",
            dc.html_headings_in_details("<details>\n### In\nx</details>\n### Out\n"),
        )

    def test_check_decorate_and_check_again(self):
        code, _, err = said(dc.main, ["--check"])
        self.assertEqual(1, code)
        self.assertIn("is not decorated", err)
        code, out, _ = said(dc.main, [])
        self.assertEqual((0, "Successfully decorated %s\n" % self.path), (code, out))
        text = read(self.path)
        self.assertIn("## [Unreleased]\n\n- new\n", text)
        self.assertIn(
            "<summary><b>Show Changelog for version 1.1.0 - 2026-02-01</b></summary>\n\n<h3>Added</h3>\n", text
        )
        self.assertEqual(1, text.count("<summary><b>done</b></summary>"))
        self.assertEqual((0, "%s: decoration up to date\n" % self.path, ""), said(dc.main, ["--check"]))

    def test_a_missing_changelog_stops(self):
        os.remove(self.path)
        self.assertEqual((1, "Error: %s not found\n" % self.path, ""), said(dc.main, []))


class ThePrograms(unittest.TestCase):
    def test_each_tool_runs_as_main_on_the_tree(self):
        for module in (gbo, dc):
            code = None
            with argv("--check"), contextlib.redirect_stdout(io.StringIO()):
                try:
                    runpy.run_path(module.__file__, run_name="__main__")
                except SystemExit as stopped:
                    code = stopped.code
            self.assertIn(code, (0, None), module.__name__)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
