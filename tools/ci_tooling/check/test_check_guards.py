#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the tree guards of ci_tooling: each guard runs over a small tree under build/, and each verdict shows.

Usage: python -m tools.ci_tooling.check.test_check_guards

The guards are check_duplicate_symbols, check_frame_specs, check_module_graph, check_owned_context,
check_test_coverage, check_test_matrix and check_version_sites. The tests also reach baseline.py, src_symbols.py and
gen_tools_inventory.py. Each test sets the paths of one guard to its tree, and puts the real paths back after.
"""

import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_duplicate_symbols as duplicates  # noqa: E402
from tools.ci_tooling.check import check_frame_specs as frame_specs  # noqa: E402
from tools.ci_tooling.check import check_module_graph as module_graph  # noqa: E402
from tools.ci_tooling.check import check_owned_context as owned  # noqa: E402
from tools.ci_tooling.check import check_test_coverage as test_coverage  # noqa: E402
from tools.ci_tooling.check import check_test_matrix as test_matrix  # noqa: E402
from tools.ci_tooling.check import check_version_sites as version_sites  # noqa: E402
from tools.ci_tooling.generate import gen_tools_inventory  # noqa: E402
from tools.ci_tooling.lib import baseline  # noqa: E402
from tools.ci_tooling.lib import src_symbols  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_check_guards")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def said(call, *args):
    """(status, what the call printed to stdout and to stderr)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        status = call(*args)
    return status, out.getvalue()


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


class TheLibrary(unittest.TestCase):
    def test_the_baseline(self):
        tree = fresh("baseline")
        path = os.path.join(tree, "floor.json")
        self.assertEqual(set(), baseline.load(path))
        self.assertEqual(2, baseline.save(path, (one for one in ("a", "b"))))
        self.assertEqual({"a", "b"}, baseline.load(path))
        new, known, fixed = baseline.filter_new(["a", "c"], lambda one: one, path)
        self.assertEqual((["c"], 1, 1), (new, known, fixed))
        self.assertTrue(baseline.path_for("/x/check_y.py").endswith("check_y_baseline.json"))
        self.assertTrue(baseline.path_for("/x/check_y.py", "other").endswith("other.json"))

    def test_the_blanks_of_the_symbols(self):
        text = 'int a; // note\n/* two\nlines */ char *s = "x;y";\nchar c = \'"\';\n'
        self.assertEqual(text.count("\n"), src_symbols.blank_comments(text).count("\n"))
        self.assertNotIn("note", src_symbols.blank_comments(text))
        self.assertIn('"x;y"', src_symbols.blank_comments(text))
        blank = src_symbols.blank_comments_and_strings(text)
        self.assertNotIn("x;y", blank)
        self.assertNotIn('"', blank)
        self.assertEqual(text.count("\n"), blank.count("\n"))

    def test_the_inventory_entry(self):
        from tools import harness

        calls = []
        with Patched(harness, doc_gen=lambda check: calls.append(check) or 0):
            kept = sys.argv
            try:
                sys.argv = ["gen_tools_inventory", "--check"]
                self.assertEqual(0, gen_tools_inventory.main())
            finally:
                sys.argv = kept
        self.assertEqual([True], calls)


class TheDuplicateSymbols(unittest.TestCase):
    def test_a_tree_with_and_without_a_duplicate(self):
        tree = fresh("duplicates")
        src = pathlib.Path(tree) / "src"
        write(str(src / "a.c"), "int shared = 1;\nconst int table = 2;\nconst int pub = 1;\nint only_a = 0;\n")
        write(str(src / "b.cpp"), "int shared = 2;\nconst int table = 3;\n")
        write(str(src / "c.c"), "const int pub = 2;\n")
        write(str(src / "pub.h"), "extern const int pub;\n")
        real_scan, real_externs = duplicates.scan, duplicates.externs
        with Patched(
            duplicates,
            _ROOT=tree,
            scan=lambda: real_scan(src),
            externs=lambda: real_externs(src),
        ):
            status, text = said(duplicates.main)
            self.assertEqual(1, status)
            self.assertIn("  shared:", text)
            self.assertIn("  pub:", text)
            self.assertNotIn("table", text)
            self.assertIn("src/a.c:1", text)
            self.assertIn("2 duplicated symbol(s)", text)
            write(str(src / "b.cpp"), "const int table = 3;\n")
            write(str(src / "c.c"), "int other = 2;\n")
            status, text = said(duplicates.main)
            self.assertEqual(0, status)
            self.assertIn("unique", text)
            self.assertEqual("/elsewhere/x.c", duplicates._rel("/elsewhere/x.c"))


class TheModuleGraph(unittest.TestCase):
    def test_a_cycle_and_a_clean_graph(self):
        mods = {"a": {"public": ["b"]}, "b": {"public": ["a"]}}
        verdict = {"cycles": [["a", "b"]], "audit": 1}
        fake = dict(
            discover=lambda: (mods, {}),
            scan=lambda found: None,
            resolve=lambda found, owner: None,
            cycles=lambda found: verdict["cycles"],
            audit=lambda found, kinds, strict: verdict["audit"],
        )
        with Patched(module_graph.gen_modules, **fake):
            status, text = said(module_graph.main)
            self.assertEqual(1, status)
            self.assertIn("1 dependency cycle(s) among headers", text)
            self.assertIn("cycle of 2", text)
            verdict.update(cycles=[], audit=0)
            status, text = said(module_graph.main)
            self.assertEqual(0, status)
            self.assertIn("OK - 2 modules", text)


class TheOwnedContext(unittest.TestCase):
    def test_each_kind_of_definition(self):
        tree = pathlib.Path(fresh("owned"))
        write(
            str(tree / "src" / "a.c"),
            "\n".join(
                [
                    "static int s_loose;",
                    "static widget_ctx s_ok;",
                    "widget_ctx g_shared;",
                    "namespace {",
                    "foo_ctx s_anon;",
                    "}",
                    "int _test_vec[4] = {0};",
                    "int Foo::count = 0;",
                    "const int k_table[2] = {1, 2};",
                    "Sha256Ns Sha256 = {0};",
                    "conn_pool_t conn_pool[4];",
                    "  int indented;",
                    "return x;",
                    "int f(void);",
                    "// a comment",
                    "",
                ]
            ),
        )
        write(str(tree / "src" / "a.h"), "extern widget_ctx g_shared;\nextern pool_ctx s_ctx;\nextern int plain;\n")
        floor = str(tree / "floor.json")
        with Patched(owned, ROOT=tree, SRC=tree / "src", BASELINE=floor):
            status, text = said(owned.main, [])
            self.assertEqual(1, status)
            self.assertIn("`s_loose`", text)
            self.assertIn("`g_shared`", text)
            self.assertNotIn("s_anon", text.split("published")[0])
            self.assertIn("published by `extern` in a header", text)
            self.assertNotIn("_test_vec", text)
            self.assertNotIn("Foo::count", text)
            status, text = said(owned.main, ["--baseline"])
            self.assertEqual(0, status)
            self.assertIn("recorded 3 known linkage site(s)", text)
            status, text = said(owned.main, [])
            self.assertEqual(0, status)
            self.assertIn("(3 known linkage site(s) remain)", text)
            write(str(tree / "src" / "a.h"), "extern pool_ctx s_ctx;\n")
            status, text = said(owned.main, [])
            self.assertIn("2 known linkage site(s) remain, 1 fixed", text)
            write(str(tree / "src" / "a.c"), "static widget_ctx s_ok;\n")
            os.remove(floor)
            status, text = said(owned.main, [])
            self.assertEqual(0, status)
            self.assertIn("lives in an owned _ctx.", text)
            write(str(tree / "src" / "a.c"), "static int s_new;\n")
            status, text = said(owned.main, [])
            self.assertEqual(1, status)
            self.assertNotIn("published", text)
            write(str(tree / "src" / "a.c"), "static widget_ctx s_ok;\n")
            write(str(tree / "src" / "a.h"), "extern widget_ctx g_shared;\n")
            status, text = said(owned.main, [])
            self.assertEqual(1, status)
            self.assertNotIn("no TU owns", text)


class TheTestCoverage(unittest.TestCase):
    def test_the_units_that_no_env_names(self):
        tree = fresh("test_coverage")
        for name in ("src/a/x.c", "src/b/y.cpp", "src/c/z.c", "src/c/z.h", "src/vendor/v.c"):
            write(os.path.join(tree, name), "\n")
        matrix = os.path.join(tree, "test_matrix.json")
        write(matrix, json.dumps({"envs": {"one": {"src": ["+<a/x.c>", "-<c/z.c>"]}, "two": {}}}))
        floor = os.path.join(tree, "floor.json")
        with Patched(test_coverage, ROOT=tree, MATRIX=matrix, BASELINE=floor, EXEMPT=("src/vendor/",)):
            status, text = said(test_coverage.main, ["--list"])
            self.assertEqual((0, "src/b/y.cpp\nsrc/c/z.c\n"), (status, text))
            status, text = said(test_coverage.main, [])
            self.assertEqual(1, status)
            self.assertIn("2 src/ translation unit(s) have no test env", text)
            status, text = said(test_coverage.main, ["--save"])
            self.assertIn("recorded 2 uncovered TU(s)", text)
            status, text = said(test_coverage.main, [])
            self.assertEqual(0, status)
            self.assertIn("OK - 1 of 3 src/ TU(s) named by an env (2 known gap(s) remain, 0 closed)", text)


class TheTestMatrix(unittest.TestCase):
    def test_a_dead_and_a_redundant_entry(self):
        tree = fresh("test_matrix")
        matrix = os.path.join(tree, "test_matrix.json")
        envs = {
            "base": {"src": ["+<shared/ip/ip.c>"]},
            "child": {
                "src": [
                    "${env:base.build_src_filter}",
                    "+<shared/ip/ip.c>",
                    "+<no/such/file.c>",
                    "+<include/MMgr/none.c>",
                    "plain",
                ]
            },
            "rebased": {"src": ["${env:base.build_src_filter}", "-<shared/ip/ip.c>"]},
            "lone": {"src": ["+<shared/ip/ip.c>"]},
            "empty": {},
        }
        write(matrix, json.dumps({"envs": envs}))
        floor = os.path.join(tree, "floor.json")
        with Patched(test_matrix, MATRIX=matrix, BASELINE=floor):
            status, text = said(test_matrix.main, [])
            self.assertEqual(1, status)
            self.assertIn("child: [dead entry] +<no/such/file.c> names no file", text)
            self.assertNotIn("include/MMgr", text)
            self.assertIn("child: [redundant] +<shared/ip/ip.c> is already carried by base", text)
            write(
                matrix,
                json.dumps({"envs": dict(envs, child={"src": ["${env:base.build_src_filter}", "+<shared/ip/ip.c>"]})}),
            )
            status, text = said(test_matrix.main, ["--baseline"])
            self.assertIn("recorded 1 known redundant entry(s)", text)
            status, text = said(test_matrix.main, [])
            self.assertEqual(0, status)
            self.assertIn("(1 known redundant entry(s) remain)", text)
            write(matrix, json.dumps({"envs": {"base": envs["base"], "lone": envs["lone"]}}))
            status, text = said(test_matrix.main, [])
            self.assertEqual("check_test_matrix: OK - every filter entry names a file\n", text)
        self.assertIsNone(test_matrix.entry_glob("-<x>"))
        self.assertIsNone(test_matrix.base_of(["+<x>"]))


class TheVersionSites(unittest.TestCase):
    def test_each_kind_of_site(self):
        tree = fresh("version_sites")
        cfg = os.path.join(tree, ".bumpversion.cfg")
        write(
            cfg,
            "[bumpversion]\ncurrent_version = 9.8.7\n\n"
            "[bumpversion:file:good.txt]\nsearch = v{current_version}\n\n"
            "[bumpversion:file:gone.txt]\n\n"
            "[bumpversion:file:none.txt]\nsearch = release {current_version}\n\n"
            "[bumpversion:file:extra.txt]\nsearch = v{current_version}\n",
        )
        write(os.path.join(tree, "good.txt"), "v9.8.7\n")
        write(os.path.join(tree, "none.txt"), "nothing here\n")
        write(os.path.join(tree, "extra.txt"), "v9.8.7\nversion 9.8.7\n")
        write(os.path.join(tree, "loose.md"), "the version is 9.8.7\n")
        write(os.path.join(tree, "stamp.c"), "// ProtoCore v9.8.7 - Copyright (C) 2026 Douglas Quigg\n")
        write(os.path.join(tree, "constant.c"), "rfc 9.8.7.1 and 19.8.7\n")
        write(os.path.join(tree, "build", "out.txt"), "v9.8.7\n")
        write(os.path.join(tree, "build", "deep", "out.txt"), "v9.8.7\n")
        write(os.path.join(tree, "sub", "package-lock.json"), "v9.8.7\n")
        write(os.path.join(tree, "docs", "learn", "rfc", "a.txt"), "v9.8.7\n")
        write(os.path.join(tree, ".git", "HEAD"), "v9.8.7\n")
        write(os.path.join(tree, "release.txt"), "release 9.8.7\n")
        write(os.path.join(tree, "locked.txt"), "v9.8.7\n")
        real_read = version_sites.read

        def read(path):
            if path.endswith("locked.txt"):
                raise OSError("the file is locked")
            return real_read(path)

        with Patched(version_sites, ROOT=tree, CFG=cfg, read=read):
            kept = sys.argv
            try:
                sys.argv = ["check_version_sites"]
                status, text = said(version_sites.main)
                self.assertEqual(1, status)
                self.assertIn("(4):", text)
                self.assertIn("gone.txt: named in the config, absent from the tree", text)
                self.assertIn("none.txt: search string 'release 9.8.7' does not occur", text)
                self.assertIn("extra.txt: 1 occurrence(s) of 9.8.7 lie outside", text)
                self.assertIn("loose.md: carries version 9.8.7", text)
                write(
                    cfg,
                    "[bumpversion]\ncurrent_version = 9.8.7\n\n[bumpversion:file:good.txt]\nsearch = v{current_version}\n",
                )
                for name in ("loose.md", "extra.txt"):
                    os.remove(os.path.join(tree, name))
                status, text = said(version_sites.main)
                self.assertEqual(0, status)
                self.assertIn("every site carrying version 9.8.7 is registered", text)
                sys.argv = ["check_version_sites", "--quiet"]
                status, text = said(version_sites.main)
                self.assertEqual((0, ""), (status, text))
                write(cfg, "[other]\n")
                self.assertEqual(
                    (["%s has no [bumpversion] section" % ".bumpversion.cfg"], None), version_sites.check()
                )
            finally:
                sys.argv = kept


class TheFrameSpecs(unittest.TestCase):
    def test_the_length_of_a_literal(self):
        self.assertEqual(3, frame_specs.literal_length('"abc"'))
        self.assertEqual(4, frame_specs.literal_length('"ab" "cd"'))
        self.assertEqual(2, frame_specs.literal_length(r'"\n\q"'))
        self.assertEqual(2, frame_specs.literal_length(r'"\x41g"'))
        self.assertEqual(1, frame_specs.literal_length(r'"\xff"'))
        self.assertEqual(2, frame_specs.literal_length(r'"\1014"'))
        self.assertEqual(2, frame_specs.literal_length(r'"\09"'))
        self.assertEqual(1, frame_specs.literal_length(r'"\7"'))

    def tree(self):
        where = pathlib.Path(fresh("frame_specs"))
        write(str(where / "src" / "good.c"), 'F f[] = {{PROTOCORE_FK_LIT, 0, 3, "abc"}};\n')
        write(str(where / "src" / "plain.c"), "int x;\n")
        write(str(where / "src" / "notes.txt"), 'F f[] = {{PROTOCORE_FK_LIT, 0, 9, "abc"}};\n')
        write(str(where / "src" / ".pio" / "gen.c"), 'F f[] = {{PROTOCORE_FK_LIT, 0, 9, "abc"}};\n')
        write(str(where / "test" / "build" / "gen.c"), 'F f[] = {{PROTOCORE_FK_LIT, 0, 9, "abc"}};\n')
        write(
            str(where / "test" / "bad.c"),
            'F f[] = {\n    {PROTOCORE_FK_LIT, 0, 5, "ab" "c"},\n    {PROTOCORE_FK_LIT, 0, 1, "\\r\\n"},\n};\n',
        )
        return where

    def test_the_verdicts(self):
        where = self.tree()
        with Patched(frame_specs, ROOT=where):
            status, text = said(frame_specs.main, [])
            self.assertEqual(1, status)
            self.assertIn("2 frame literal(s) with a wrong length", text)
            self.assertIn("test/bad.c:2: declared 5, literal is 3 bytes", text)
            self.assertIn("test/bad.c:3: declared 1, literal is 2 bytes", text)
            self.assertNotIn("gen.c", text)
            status, text = said(frame_specs.main, ["--fix"])
            self.assertEqual(0, status)
            self.assertIn("corrected 2 length(s) of 3 checked", text)
            self.assertIn('{PROTOCORE_FK_LIT, 0, 3, "ab" "c"}', (where / "test" / "bad.c").read_text())
            status, text = said(frame_specs.main, [])
            self.assertEqual(0, status)
            self.assertIn("OK - 3 frame literal(s)", text)


class ThePrograms(unittest.TestCase):
    def test_each_guard_runs_as_a_program(self):
        for name in ("check_module_graph", "check_duplicate_symbols", "check_version_sites", "check_frame_specs"):
            done = subprocess.run(
                [sys.executable, "-m", "tools.ci_tooling.check." + name], cwd=ROOT, capture_output=True, text=True
            )
            self.assertIn(done.returncode, (0, 1), name + done.stdout + done.stderr)
        for name in ("check_owned_context", "check_test_coverage", "check_test_matrix"):
            done = subprocess.run(
                [sys.executable, "-m", "tools.ci_tooling.check." + name], cwd=ROOT, capture_output=True, text=True
            )
            self.assertIn(done.returncode, (0, 1), name + done.stdout + done.stderr)
        # A run by path, and not with -m: then the root of the repository is not on sys.path at the start.
        script = os.path.join(ROOT, "tools", "ci_tooling", "generate", "gen_tools_inventory.py")
        done = subprocess.run([sys.executable, script, "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertIn(done.returncode, (0, 1), done.stdout + done.stderr)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
