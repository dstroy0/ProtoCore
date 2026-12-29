#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_cmake, which writes test/CMakeLists.txt from test/test_matrix.json.
#
#   Usage:  python tools/ci_tooling/build/test_gen_cmake.py
#
# Each test makes a small tree under build/test_gen_cmake/ and points the module at it. The tracked files do not
# change.

import contextlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import gen_cmake as gc

WORK = os.path.join(ROOT, "build", "test_gen_cmake")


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
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(text)
    return full


def tree(name):
    """A fake repo root: library sources, two suites, a host mock, and a libdeps folder with one package."""
    root = os.path.join(WORK, name)
    shutil.rmtree(root, ignore_errors=True)
    put(root, "src/lib/one.c")
    put(root, "src/lib/two.c")
    put(root, "src/lib/note.h")
    put(root, "top.c")
    put(root, "test/unit/a/test_a.c", '#include "lfs_mock.h"\n#include <stdio.h>\n')
    put(root, "test/unit/b/test_b.c", '#include "lfs_mock.h"\n')
    put(root, "test/core_setup/hal/host/lfs_mock.h", "#include <lfs.h>\n#include <lfs_mock.h>\n")
    put(root, ".pio/libdeps/host/Unity/src/unity.c")
    put(root, ".pio/libdeps/host/littlefs/include/lfs.h")
    put(root, ".pio/libdeps/host/littlefs/src/lfs.c")
    put(root, ".pio/libdeps/host/littlefs/src/lfs.txt")
    put(root, ".pio/libdeps/host/headers_only/include/h.h")
    return root


SUITES = {
    "unit/a": {"own_main": False},
    "unit/b": {"own_main": True},
}


def suites_stub(declared=SUITES):
    return types.SimpleNamespace(declared=lambda: (declared, {}))


class TheEnvFields(unittest.TestCase):
    def test_inherited_puts_the_base_first_and_stops_on_a_loop(self):
        envs = {"base": {"src": ["+<a>"], "base": "env:top"}, "top": {"src": ["+<t>"], "base": "env:base"}}
        self.assertEqual(["+<a>", "+<t>"], gc.inherited(envs, "top", "src"))
        self.assertEqual([], gc.inherited(envs, "absent", "src"))

    def test_split_flags_takes_includes_and_defines(self):
        incs, defs = gc.split_flags(["${env.flags}", "; note", "-Ione", "-I", "two", "-DX=1", "-Isrc"])
        self.assertEqual(["one", "two", "src"], incs[:3])
        self.assertEqual(len(gc.BASE_INCLUDES) + 2, len(incs))
        self.assertEqual(["X=1"], defs)
        with self.assertRaises(SystemExit) as stopped:
            gc.split_flags(["-DX=1", "-fsanitize=thread"])
        self.assertIn("-fsanitize=thread", str(stopped.exception))

    def test_expand_interpolation_follows_each_env_once(self):
        envs = {
            "base": {"src": ["+<b.c>"]},
            "mid": {"base": "env:base", "src": ["+<m.c>", "${env:mid.build_src_filter}"]},
        }
        globs = ["+<x.c>", " ${env:mid.build_src_filter} ", "${env:absent.build_src_filter}"]
        self.assertEqual(["+<x.c>", "+<b.c>", "+<m.c>"], gc.expand_interpolation(envs, globs))

    def test_first_sentence_and_target_names(self):
        self.assertEqual("One.", gc.first_sentence("One. Two."))
        self.assertEqual("Last!", gc.first_sentence("Last!"))
        self.assertEqual(".x?", gc.first_sentence(".x? Y"))
        self.assertEqual("no stop", gc.first_sentence("no stop"))
        self.assertEqual({"unit/a": "env"}, gc.target_names("env", ["unit/a"]))
        self.assertEqual(
            {"x/server": "env__x_server", "y/server": "env__y_server"},
            gc.target_names("env", ["x/server", "y/server"]),
        )
        self.assertEqual({"a": "env__a", "a ": "env__a "}, gc.target_names("env", ["a", "a "]))
        self.assertEqual('C:/a \\"b\\"', gc.cmake_escape('C:\\a "b"'))


class TheTree(unittest.TestCase):
    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1])

    def test_resolve_src_finds_files_and_globs_once(self):
        with patched(gc, ROOT=self.root):
            found, missing = gc.resolve_src(
                ["+<lib/one.c>", "-<lib/two.c>", "lib/*.c", "../top.c", "+<lib/one.c>", "x/*.c"]
            )
        self.assertEqual(["src/lib/one.c", "src/lib/two.c", "top.c"], found)
        self.assertEqual(["x/*.c"], missing)

    def test_reached_headers_reads_the_host_mocks_once(self):
        with patched(gc, ROOT=self.root):
            self.assertEqual({"lfs_mock.h", "lfs.h", "stdio.h"}, gc.reached_headers("unit/a"))
            self.assertEqual(set(), gc.reached_headers("unit/absent"))

    def test_lib_packages_takes_each_package_with_both_folders(self):
        with patched(gc, ROOT=self.root):
            incs, pkgs = gc.lib_packages("native_a")
        self.assertEqual([".pio/libdeps/host/littlefs/include"], incs)
        self.assertEqual([(["lfs.h"], [".pio/libdeps/host/littlefs/src/lfs.c"])], pkgs)
        shutil.rmtree(os.path.join(self.root, ".pio", "libdeps", "host"))
        put(self.root, ".pio/libdeps/native_a/pkg/include/p.h")
        put(self.root, ".pio/libdeps/native_a/pkg/src/p.c")
        with patched(gc, ROOT=self.root):
            self.assertEqual([".pio/libdeps/native_a/pkg/include"], gc.lib_packages("native_a")[0])
            self.assertEqual(([], []), gc.lib_packages("native_b"))

    def test_the_owed_includes_go_on_their_own_file(self):
        owed = os.path.join(self.root, "test", "yanked_includes.json")
        with patched(gc, OWED=owed):
            self.assertEqual({}, gc.load_owed())
            put(
                self.root, "test/yanked_includes.json", json.dumps({"owed": {"src/b.c": ['"x.h"', "<y.h>"], "a.c": []}})
            )
            owed_map = gc.load_owed()
        self.assertEqual("", gc.render_owed({}))
        text = gc.render_owed(owed_map)
        self.assertIn('set_source_files_properties("${PROTOCORE_ROOT}/src/b.c" PROPERTIES COMPILE_OPTIONS', text)
        self.assertIn('"-include;x.h;-include;y.h"', text)
        self.assertNotIn("a.c", text)

    def test_make_runner_asks_the_harness_and_looks_for_the_file(self):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            put(self.root, "test/unit/a/" + gc.GENERATED_RUNNER)

        with patched(gc, ROOT=self.root), patched(gc.subprocess, run=run):
            self.assertTrue(gc.make_runner("unit/a"))
        self.assertEqual(["runners", "gen", "test/unit/a"], calls[0][2:])
        with patched(gc, ROOT=self.root), patched(gc.subprocess, run=lambda cmd, **kw: None):
            self.assertFalse(gc.make_runner("unit/b"))


ENVS = {
    "esp32_only": {"tests": ["unit/a"]},
    "native_empty": {"tests": []},
    "native_base": {"src": ["+<lib/one.c>"], "flags": ["-DBASE"]},
    "native_two": {
        "base": "env:native_base",
        "desc": "Two\n  suites. More words.",
        "src": ["+<lib/none.c>"],
        "tests": ["unit/a", "unit/b"],
    },
    "native_lost": {"tests": ["unit/lost"]},
    "native_plain": {"tests": ["unit/b"]},
}


class TheRender(unittest.TestCase):
    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1])
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gc, ROOT=self.root, OWED=os.path.join(self.root, "none.json")))
        self.stack.enter_context(patched(gc, gen_suites=suites_stub()))

    def tearDown(self):
        self.stack.close()

    def test_each_native_suite_becomes_a_target(self):
        warn, dropped = [], []
        made = []

        def make_runner(test):
            made.append(test)
            return True

        with patched(gc, make_runner=make_runner):
            text, count = gc.render(ENVS, warn, dropped)
        self.assertEqual(3, count)
        self.assertEqual(["unit/a"], made)
        self.assertEqual(["native_lost"], dropped)
        self.assertIn("native_two: src filter matches nothing: +<lib/none.c>", warn)
        self.assertIn("native_lost: the matrix runs unit/lost and no CMakeLists declares it", warn)
        self.assertIn("# Two suites.\nprotocore_env(native_two__a\n  SUITE unit/a\n", text)
        self.assertIn('    "${PROTOCORE_ROOT}/.pio/libdeps/host/littlefs/src/lfs.c"\n', text)
        self.assertIn('  DEFINES\n    "BASE"\n', text)
        self.assertIn(
            'protocore_env(native_plain\n  SUITE unit/b\n  SOURCES\n    "${PROTOCORE_ROOT}/.pio/libdeps/host/littlefs/src/'
            'lfs.c"\n  LIBS\n',
            text,
        )
        self.assertNotIn("esp32_only", text)

    def test_a_runner_that_does_not_come_drops_its_target(self):
        warn, dropped = [], []
        with patched(gc, make_runner=lambda test: False):
            _, count = gc.render({"native_a": {"tests": ["unit/a"]}}, warn, dropped)
        self.assertEqual((0, ["native_a"]), (count, dropped))
        self.assertIn("native_a: no main() and no unity_runner.c", warn[0])
        put(self.root, "test/unit/a/" + gc.GENERATED_RUNNER)
        _, count = gc.render({"native_a": {"tests": ["unit/a"]}}, [], [])
        self.assertEqual(1, count)
        os.remove(os.path.join(self.root, "test", "unit", "a", gc.GENERATED_RUNNER))
        _, count = gc.render({"native_a": {"tests": ["unit/a"]}}, [], [], make_runners=False)
        self.assertEqual(1, count)


class TheMain(unittest.TestCase):
    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1])
        self.matrix = put(self.root, "test/test_matrix.json", json.dumps({"envs": {"native_b": {"tests": ["unit/b"]}}}))
        self.out = os.path.join(self.root, "test", "CMakeLists.txt")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(gc, ROOT=self.root, OWED=os.path.join(self.root, "none.json"), MATRIX=self.matrix, OUT=self.out)
        )
        self.stack.enter_context(patched(gc, gen_suites=suites_stub()))
        self.argv = sys.argv

    def tearDown(self):
        sys.argv = self.argv
        self.stack.close()

    def main(self, *argv):
        sys.argv = ["gen_cmake", *argv]
        return said(gc.main)

    def test_check_write_and_check_again(self):
        code, _, err = self.main("--check")
        self.assertEqual(1, code)
        self.assertIn("test/CMakeLists.txt is stale", err)
        code, out, _ = self.main()
        self.assertEqual((0, "wrote test/CMakeLists.txt: 1 targets\n"), (code, out))
        self.assertEqual((0, "test/CMakeLists.txt is current (1 targets)\n", ""), self.main("--check"))
        self.assertEqual((0, "", ""), self.main("--check", "--quiet"))
        self.assertEqual((0, "", ""), self.main("--quiet"))

    def test_a_write_names_each_warning(self):
        put(
            self.root,
            "test/test_matrix.json",
            json.dumps({"envs": {"native_b": {"src": ["+<z.c>"], "tests": ["unit/b"]}}}),
        )
        code, _, err = self.main()
        self.assertEqual((0, "  native_b: src filter matches nothing: +<z.c>\n"), (code, err))

    def test_a_dropped_target_stops_the_write(self):
        put(self.root, "test/test_matrix.json", json.dumps({"envs": {"native_x": {"tests": ["unit/lost"]}}}))
        code, _, err = self.main()
        self.assertEqual(1, code)
        self.assertIn("gen_cmake: 1 target(s) could not be rendered", err)
        self.assertIn("  native_x: the matrix runs unit/lost and no CMakeLists declares it\n", err)
        self.assertFalse(os.path.exists(self.out))


class TheScript(unittest.TestCase):
    def test_the_tree_file_is_current(self):
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "gen_cmake.py"), "--check", "--quiet"], capture_output=True, text=True
        )
        self.assertEqual((0, ""), (run.returncode, run.stderr))

    def test_the_script_runs_as_main(self):
        old = sys.argv
        sys.argv = ["gen_cmake", "--check", "--quiet"]
        try:
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(os.path.join(HERE, "gen_cmake.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(0, stopped.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
