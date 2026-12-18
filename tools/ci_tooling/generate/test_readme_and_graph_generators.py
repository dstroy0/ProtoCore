#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_readme_intro and gen_dep_graph.

Usage: python tools/ci_tooling/generate/test_readme_and_graph_generators.py

Each test points a tool at files under build/test_readme_and_graph_generators/. A stand-in for
subprocess.run gives the output of `ninja -t deps`. Thus no build and no ninja are necessary.
"""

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
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import gen_dep_graph as gdg
from tools.ci_tooling.generate import gen_readme_intro as gri
from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_readme_and_graph_generators")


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
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


SKETCH = (
    "// SPDX-License-Identifier: AGPL-3.0-or-later\n// Copyright\n\n/**\n * @file Basic.ino\n */\n\n"
    '#include "protocore.h"\nvoid setup() { on_http("/"); begin_http(); }\nvoid loop() { handle(); }\n'
)
COVERAGE = (
    '<coverage><file path="a.c"><lineToCover lineNumber="1" covered="true" branchesToCover="4" '
    'coveredBranches="3"/><lineToCover lineNumber="2" covered="false"/></file><file path="b.c"></file></coverage>'
)


class TheQuickStart(unittest.TestCase):
    def test_the_block_is_the_sketch_body(self):
        sketch = put(os.path.join(fresh("quick"), "Basic.ino"), SKETCH)
        with patched(gri, SKETCH=sketch):
            block = gri.render_quick_start()
        self.assertIn('```cpp\n#include "protocore.h"\nvoid setup()', block)
        self.assertNotIn("@file", block)
        self.assertNotIn("SPDX", block)

    def test_a_sketch_that_is_not_there_or_short_stops(self):
        where = fresh("quick_bad")
        with patched(gri, SKETCH=os.path.join(where, "absent.ino")):
            with self.assertRaisesRegex(SystemExit, "cannot read"):
                gri.render_quick_start()
        sketch = put(os.path.join(where, "Short.ino"), '#include "protocore.h"\n')
        with patched(gri, SKETCH=sketch), self.assertRaisesRegex(SystemExit, "no longer contains 'on_http\\('"):
            gri.render_quick_start()


class TheStatus(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        self.coverage = os.path.join(self.where, "coverage.xml")
        self.report = os.path.join(self.where, "TEST_REPORT.md")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gri, COVERAGE=self.coverage, REPORT=self.report))

    def tearDown(self):
        self.stack.close()

    def test_coverage_numbers(self):
        self.assertIsNone(gri.coverage_numbers())
        put(self.coverage, "<coverage></coverage>")
        self.assertIsNone(gri.coverage_numbers())
        put(self.coverage, COVERAGE)
        self.assertEqual((50.0, 75.0, 2), gri.coverage_numbers())
        put(self.coverage, '<file path="a.c"><lineToCover covered="true"/></file>')
        self.assertEqual((100.0, None, 1), gri.coverage_numbers())

    def test_test_numbers(self):
        self.assertEqual((None, None), gri.test_numbers())
        put(self.report, "Run 7 of 9.\n**4,321** tests: 4321 passed over 12 auto-discovered native envs\n")
        self.assertEqual((4321, 12), gri.test_numbers())
        put(self.report, "10  passed, over 3 native envs\n")
        self.assertEqual((10, 3), gri.test_numbers())

    def test_render_status(self):
        self.assertEqual(
            "| | |\n| --- | --- |\n| External audit | **none** - no third party has reviewed this library |",
            gri.render_status().split("\n\n")[0],
        )
        put(self.coverage, COVERAGE)
        put(self.report, "1234 passed over 5 native envs\n")
        status = gri.render_status()
        self.assertIn("| Host test suite | **1,234 tests** pass across 5 native environments |", status)
        self.assertIn("| Measured coverage | **50.0% line**, **75.0% branch** over 2 instrumented files |", status)
        put(self.coverage, '<file path="a.c"><lineToCover covered="true"/></file>')
        self.assertIn("| Measured coverage | **100.0% line** over 1 instrumented files |", gri.render_status())

    def test_main_writes_both_regions(self):
        readme = put(
            os.path.join(self.where, "README.md"),
            "".join("%s\nold\n%s\n" % (r.begin, r.end) for r in gri.REGIONS),
        )
        put(self.report, "1 passed over 1 native envs\n")
        with patched(gri, README=readme):
            with argv("--check"):
                self.assertEqual(1, said(gri.main)[0])
            with argv():
                self.assertEqual(0, said(gri.main)[0])
            with argv("--check"):
                self.assertEqual(0, said(gri.main)[0])
        text = read(readme)
        self.assertIn("| Host test suite | **1 tests** pass across 1 native environments |", text)
        self.assertIn("```cpp\n", text)


DEPS = """
    C:/orphan/line.h
CMakeFiles/native_coap__observe.dir/src/coap.c.obj: #deps 3, deps mtime 1 (VALID)
    {root}/src/services/iot/coap/coap.h
    {root}/src/services/iot/coap/coap.c
    {root}/test/notes.json
    {outside}/stdio.h

CMakeFiles\\native_tcp.dir\\tcp.c.obj: #deps 1, deps mtime 1 (VALID)
    {root}/src/services/iot/coap/coap.h
build.ninja: #deps 1
    {root}/src/skipped.h
"""


def deps_text(root):
    return DEPS.format(root=root.replace("\\", "/"), outside=os.path.dirname(root).replace("\\", "/") + "/elsewhere")


class TheDependencyGraph(unittest.TestCase):
    def test_base_env_and_rel_dep(self):
        self.assertEqual("native_ssh", gdg.base_env("native_ssh__transport_test_transport"))
        self.assertEqual("native_tcp", gdg.base_env("native_tcp"))
        self.assertEqual("src/a.h", gdg.rel_dep(os.path.join(ROOT, "src", "a.h")))
        self.assertIsNone(gdg.rel_dep(os.path.join(os.path.dirname(ROOT), "x.h")))

        def other_drive(path, start):
            raise ValueError("path is on mount 'Z:', start on mount 'D:'")

        with patched(gdg.os.path, relpath=other_drive):
            self.assertIsNone(gdg.rel_dep("Z:/x.h"))

    def test_declared_envs(self):
        matrix = put(
            os.path.join(fresh("declared"), "test_matrix.json"),
            json.dumps({"envs": {"native_a": {"tests": ["x"]}, "native_base": {}, "native_codeql": {"tests": ["y"]}}}),
        )
        with patched(gdg, MATRIX=matrix):
            self.assertEqual(["native_a"], gdg.declared_envs())

    def test_ninja_deps_reads_each_record(self):
        calls = []

        def run(cmd, **kw):
            calls.append((cmd, kw["cwd"]))
            return types.SimpleNamespace(stdout=deps_text(ROOT))

        with patched(gdg.subprocess, run=run):
            graph = gdg.ninja_deps("build/native")
        self.assertEqual([(["ninja", "-t", "deps"], "build/native")], calls)
        self.assertEqual(
            {
                "native_coap": {"src/services/iot/coap/coap.h", "src/services/iot/coap/coap.c"},
                "native_tcp": {"src/services/iot/coap/coap.h"},
            },
            graph,
        )

    def test_ninja_deps_stops_when_ninja_fails(self):
        def missing(cmd, **kw):
            raise FileNotFoundError(cmd[0])

        def failed(cmd, **kw):
            raise subprocess.CalledProcessError(1, cmd, stderr="  no build.ninja  ")

        with patched(gdg.subprocess, run=missing), self.assertRaisesRegex(SystemExit, "ninja not found"):
            gdg.ninja_deps("x")
        with patched(gdg.subprocess, run=failed), self.assertRaisesRegex(SystemExit, "failed in x: no build.ninja$"):
            gdg.ninja_deps("x")


class TheGraphMain(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        self.build = os.path.join(self.where, "build")
        os.makedirs(self.build)
        self.out = os.path.join(self.where, "dep_graph.json")
        envs = {"native_%02d" % i: {"tests": ["t"]} for i in range(10)}
        self.matrix = put(os.path.join(self.where, "test_matrix.json"), json.dumps({"envs": envs}))
        per_env = {"native_00": {"a.h", "b.h"}, "native_01": {"a.h"}, "native_codeql": {"c.h"}}
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gdg, MATRIX=self.matrix, ninja_deps=lambda d: dict(per_env)))

    def tearDown(self):
        self.stack.close()

    def main(self, *args):
        with argv("--build-dir", self.build, "--out", self.out, *args):
            return said(gdg.main)

    def test_a_build_dir_that_is_not_there_stops(self):
        with argv("--build-dir", os.path.join(self.where, "absent")), self.assertRaisesRegex(SystemExit, "no build at"):
            gdg.main()

    def test_the_full_graph_names_each_missing_env(self):
        _, _, err = self.main()
        self.assertIn("8 env(s) have no recorded dependencies", err)
        self.assertIn("native_02, native_03, native_04, native_05, native_06, native_07, native_08, native_09\n", err)
        self.assertEqual({"a.h": ["native_00", "native_01"], "b.h": ["native_00"]}, json.loads(read(self.out)))
        put(self.matrix, json.dumps({"envs": {"native_%02d" % i: {"tests": ["t"]} for i in range(11)}}))
        _, _, err = self.main()
        self.assertIn("native_09 ...\n", err)
        put(self.matrix, json.dumps({"envs": {"native_00": {"tests": ["t"]}}}))
        _, _, err = self.main()
        self.assertEqual("wrote %s: 2 files over 2 env(s)\n" % self.out, err)

    def test_a_subset_and_a_merge(self):
        put(self.out, json.dumps({"a.h": ["native_00", "native_09"], "old.h": ["native_00"], "z.h": ["native_09"]}))
        self.main("--envs", "native_00", "--merge")
        self.assertEqual(
            {"a.h": ["native_00", "native_09"], "b.h": ["native_00"], "z.h": ["native_09"]}, json.loads(read(self.out))
        )
        os.remove(self.out)
        self.main("--envs", "native_01", "--merge")
        self.assertEqual({"a.h": ["native_01"]}, json.loads(read(self.out)))


class ThePrograms(unittest.TestCase):
    def test_the_readme_intro_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            runpy.run_path(gri.__file__, run_name="__main__")
        self.assertEqual(0, stopped.exception.code)

    def test_the_graph_runs_as_main(self):
        where = fresh("graph_main")
        out = os.path.join(where, "dep_graph.json")
        stand_in = lambda cmd, **kw: types.SimpleNamespace(stdout=deps_text(ROOT))
        with patched(subprocess, run=stand_in), argv("--build-dir", where, "--out", out, "--envs", "native_tcp"):
            with contextlib.redirect_stderr(io.StringIO()):
                runpy.run_path(gdg.__file__, run_name="__main__")
        self.assertEqual({"src/services/iot/coap/coap.h": ["native_tcp"]}, json.loads(read(out)))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
