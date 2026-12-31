#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the tree guards of ci_tooling: each guard runs over a small tree under build/, and each verdict shows.

Usage: python -m tools.ci_tooling.check.test_check_guards

The guards are check_duplicate_symbols, check_frame_specs, check_module_graph, check_owned_context,
check_src_banned, check_test_coverage, check_test_matrix and check_version_sites. The tests also reach baseline.py, src_symbols.py,
stamp_version.py and gen_tools_inventory.py. Each test sets the paths of one guard to its tree, and puts the real paths back after.
"""

import contextlib
import io
import json
import os
import pathlib
import runpy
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
from tools.ci_tooling.check import check_src_banned as src_banned  # noqa: E402
from tools.ci_tooling.check import stamp_version as stamp  # noqa: E402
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
    # git makes its object files read-only, and Windows does not delete a read-only file.
    for path in pathlib.Path(where).rglob("*"):
        path.chmod(0o700)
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
                    "static widget_ctx s_placed PROTOCORE_POOL_PLACEMENT;",
                    "static int s_far PROTOCORE_POOL_PLACEMENT;",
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
            self.assertIn("`s_far`", text)
            self.assertNotIn("s_placed", text)
            self.assertNotIn("`PROTOCORE_POOL_PLACEMENT`", text)
            self.assertIn("`g_shared`", text)
            self.assertNotIn("s_anon", text.split("published")[0])
            self.assertIn("published by `extern` in a header", text)
            self.assertNotIn("_test_vec", text)
            self.assertNotIn("Foo::count", text)
            status, text = said(owned.main, ["--baseline"])
            self.assertEqual(0, status)
            self.assertIn("recorded 4 known linkage site(s)", text)
            status, text = said(owned.main, [])
            self.assertEqual(0, status)
            self.assertIn("(4 known linkage site(s) remain)", text)
            write(str(tree / "src" / "a.h"), "extern pool_ctx s_ctx;\n")
            status, text = said(owned.main, [])
            self.assertIn("3 known linkage site(s) remain, 1 fixed", text)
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
    def test_the_file_runs_as_a_script(self):
        # A script has its own folder on the path, and not the root of the repository.
        with Patched(sys, path=[entry for entry in sys.path if entry != ROOT]):
            loaded = runpy.run_path(version_sites.__file__, run_name="check_version_sites")
            self.assertIn(ROOT, sys.path)
        self.assertEqual(loaded["CFG"], version_sites.CFG)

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
        write(os.path.join(tree, "page.html"), "version " + "x" * 300 + " smb 9.8.7 " + "x" * 300 + " version\n")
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


BANNED_C = """\
#include <stdlib.h>
#include "a.h"
#define LONG_MACRO(x) \\
    (x)
typedef int count_t;
int g_table[4];
constexpr int LIMIT = 4;
constexpr int SEEN = 2; // PROTOCORE_ALLOW_CONSTEXPR: the standard states it
constexpr Params TABLE = {1};
struct Reg
{
    constexpr int A = 1;
    char name[8];
};
namespace space
{
constexpr int INNER = 3;
}
int proto(int x);
int split(int x,
          int y);
int attr(void) noexcept
{
    return 0;
}
static int helper(void)
{
    char buf[16];
    static char kept[16];
    constexpr int LOCAL = 1;
    snprintf(buf, 4, "x");
    snprintf(buf, 4, "y"); // PROTOCORE_ALLOW_SNPRINTF: the test states it
    memcpy(buf, kept, 1);
    free(buf);
    Ws.free(buf);
    return (int)strlen("strlen( in a string");
}
#include "late.h"
#include "late_ok.h" // PROTOCORE_ALLOW_LATE_INCLUDE: the test states it
"""

ALLMAN_C = """\
#if X \\
    && Y
#include "guarded.h"
#endif
int run(void)
{
    return 0;
}
#include "after.h"
"""


class TheSrcBanned(unittest.TestCase):
    def setUp(self):
        self.where = pathlib.Path(fresh("src_banned"))
        self.src = self.where / "src"
        write(str(self.src / "mod" / "mod.c"), BANNED_C)
        write(str(self.src / "mod" / "allman.c"), ALLMAN_C)
        write(str(self.src / "mod" / "notes.txt"), "strlen(x)\n")
        self.patch = Patched(
            src_banned,
            _ROOT=str(self.where),
            SRC=self.src,
            BASELINE=str(self.where / "sweep_baseline.json"),
            SIZE_COUNTS=self.where / "size_counts.json",
        )
        self.patch.__enter__()

    def tearDown(self):
        self.patch.__exit__()

    def hits(self, name):
        return [(line, ban) for _, line, ban, _ in src_banned.scan_file(self.src / "mod" / name)]

    def test_each_ban_in_one_file(self):
        self.assertEqual(
            [
                (7, 18),
                (17, 18),
                (28, 19),
                (31, 20),
                (33, 24),
                (34, 2),
                (36, 1),
                (38, 17),
            ],
            self.hits("mod.c"),
        )

    def test_the_standard_headers(self):
        oracle = sorted(src_banned.ORACLES)[0]
        write(str(self.where / oracle), "#include <string.h>\n")
        write(str(self.where / "tools" / "one.cpp"), '#include "x.h"\n  # include <cstdint>\n#include <unity.h>\n')
        named = ["src/mod/mod.c", "src/mod/notes.txt", "src/mod/gone.c", "tools/one.cpp", oracle]
        found = [("src/mod/mod.c", 1, 25), ("tools/one.cpp", 2, 25)]
        self.assertEqual(found, [hit[:3] for hit in src_banned.scan_std_headers(named)])
        subprocess.run(["git", "init", "-q", str(self.where)], check=True)
        subprocess.run(["git", "-C", str(self.where), "add", "-A"], check=True)
        self.assertEqual(found, [hit[:3] for hit in src_banned.scan_std_headers(["--all"])])

    def test_the_size_type(self):
        counts = self.where / "size_counts.json"
        one = "tools/size.c"
        write(str(self.where / one), "/* size_t */\nstatic size_t n;\nembed_index k;\nssize_t m; // std::x\n")
        write(str(self.where / "deps" / "dep.h"), "size_t n;\n")
        self.assertEqual({one: [2, 4]}, src_banned.size_lines([one, "deps/dep.h", "tools/gone.c"]))
        self.assertEqual([(one, 4, 26)], [hit[:3] for hit in src_banned.scan_sizes([one])])
        counts.write_text('{"tools/size.c": 2}', encoding="utf-8")
        self.assertEqual([], src_banned.scan_sizes([one]))
        counts.write_text('{"tools/size.c": 1}', encoding="utf-8")
        self.assertIn("(2 lines, 1 recorded)", src_banned.scan_sizes([one])[0][3])
        subprocess.run(["git", "init", "-q", str(self.where)], check=True)
        subprocess.run(["git", "-C", str(self.where), "add", "-A"], check=True)
        self.assertEqual([2, 4], src_banned.size_lines(["--all"])[one])

    def test_a_late_include_after_an_allman_function(self):
        self.assertEqual([(9, 17)], self.hits("allman.c"))
        write(str(self.src / "mod" / "same.c"), 'int f(void) {\n    return 0;\n}\n#include "x.h"\n')
        self.assertEqual([(4, 17)], self.hits("same.c"))

    def test_a_file_that_is_not_there(self):
        self.assertEqual([], src_banned.scan_file(self.src / "gone.c"))

    def test_a_function_head(self):
        self.assertTrue(src_banned._func_sig("int f(void) const"))
        self.assertFalse(src_banned._func_sig("int f(int a,"))
        self.assertFalse(src_banned._func_sig("int f(void) noexcept"))
        self.assertFalse(src_banned._func_sig("#define F(x)"))

    def test_the_paths(self):
        inside = str(self.src / "mod" / "mod.c")
        self.assertEqual("src/mod/mod.c", src_banned._norm(inside))
        self.assertEqual("other/x.c", src_banned._norm("other/x.c"))
        self.assertEqual(["allman.c", "mod.c"], sorted(path.name for path in src_banned.collect(["--all"])))
        self.assertEqual([inside], src_banned.collect([inside, str(self.src / "mod" / "notes.txt"), "test/x.c"]))

    def test_the_names_and_the_keys(self):
        self.assertEqual("LIMIT", src_banned._constexpr_name("constexpr int LIMIT = 4;"))
        self.assertEqual("ok", src_banned._constexpr_name("constexpr int ok(void) { return 1; }"))
        self.assertIsNone(src_banned._constexpr_name("constexpr int LIMIT"))
        self.assertIsNone(src_banned._constexpr_name("constexpr = 1"))
        path = str(self.src / "mod" / "mod.c")
        self.assertEqual("src/mod/mod.c|18|LIMIT", src_banned._key((path, 7, 18, "m")))
        self.assertEqual("src/mod/mod.c|18|line4", src_banned._key((path, 4, 18, "m")))
        self.assertEqual("src/mod/mod.c|19|buf", src_banned._key((path, 28, 19, "m")))
        self.assertEqual("src/mod/mod.c|19|line1", src_banned._key((path, 1, 19, "m")))
        self.assertEqual("src/mod/mod.c|19|line400", src_banned._key((path, 400, 19, "m")))
        self.assertEqual("src/gone.c|19|line1", src_banned._key((str(self.src / "gone.c"), 1, 19, "m")))
        self.assertEqual("src/mod/mod.c|20|snprintf", src_banned._key((path, 31, 20, "m")))
        self.assertEqual("src/mod/mod.c|1|m", src_banned._key((path, 36, 1, "m")))
        twice = [(path, 28, 19, "m"), (path, 29, 19, "m")]
        self.assertEqual(
            ["src/mod/mod.c|19|buf#1", "src/mod/mod.c|19|line29#1"],
            [src_banned._ordinal_keys(twice)[v] for v in twice],
        )
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("    char buf[2];\n")
        self.assertEqual(
            {(path, 28, 19, "m"): "src/mod/mod.c|19|buf#1", (path, 40, 19, "m"): "src/mod/mod.c|19|buf#2"},
            src_banned._ordinal_keys([(path, 28, 19, "m"), (path, 40, 19, "m")]),
        )

    def test_the_program(self):
        allman = str(self.src / "mod" / "allman.c")
        status, text = said(src_banned.main, [allman])
        self.assertEqual(1, status)
        self.assertIn("[ban #17] #include after the first function", text)
        self.assertIn("1 violation(s)", text)
        clean = str(self.src / "mod" / "clean.c")
        write(clean, "void f(void)\n{\n}\n")
        self.assertEqual((0, ""), said(src_banned.main, [clean]))
        write(clean, "char g[4];\nvoid f(void)\n{\n    char a[2];\n    memcpy(a, g, 1);\n}\n")
        status, text = said(src_banned.main, [clean])
        self.assertEqual(1, status)
        self.assertIn("2 violation(s)", text)
        status, text = said(src_banned.main, ["--baseline", clean])
        self.assertEqual(0, status)
        self.assertIn("recorded 1 known site(s)", text)
        # The floor never takes a call of the C library
        status, text = said(src_banned.main, [clean])
        self.assertEqual(1, status)
        self.assertIn("[ban #24]", text)
        self.assertIn("1 violation(s)", text)
        write(clean, "char g[4];\nvoid f(void)\n{\n    char a[2];\n}\n")
        status, text = said(src_banned.main, [clean])
        self.assertEqual(0, status)
        self.assertIn("OK - no new violations (1 known ratcheted site(s) remain)", text)
        write(clean, "char g[4];\nvoid f(void)\n{\n}\n")
        status, text = said(src_banned.main, [clean])
        self.assertEqual(0, status)


OWNER_LINE = "Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>"


class TheStampVersion(unittest.TestCase):
    def setUp(self):
        self.where = fresh("stamp_version")
        self.at = lambda *parts: os.path.join(self.where, *parts)
        write(self.at(".bumpversion.cfg"), "[bumpversion]\ncurrent_version = 9.9.9\n")
        write(self.at("src", "a.c"), "// %s\nint a;\n" % OWNER_LINE)
        write(self.at("src", "b.py"), "#!/usr/bin/env python3\n# ProtoCore v1.0.0 - %s\n" % OWNER_LINE)
        write(self.at("src", "c.md"), "<!-- ProtoCore v9.9.9 - %s -->\n" % OWNER_LINE)
        write(self.at("src", "gen.c"), "// DO NOT EDIT\n// %s\n" % OWNER_LINE)
        write(self.at("src", "plain.c"), "int plain;\n")
        write(self.at("src", "late.c"), "\n" * 12 + 'char *s = "%s";\n' % OWNER_LINE)
        write(self.at("src", "obj.o"), "// %s\n" % OWNER_LINE)
        write(self.at("src", "build", "out.c"), "// %s\n" % OWNER_LINE)
        write(self.at("tools", "prose", "ste_check.py"), "# %s\n" % OWNER_LINE)
        self.patch = Patched(stamp, ROOT=self.where, CFG=self.at(".bumpversion.cfg"))
        self.patch.__enter__()

    def tearDown(self):
        self.patch.__exit__()

    def run_main(self, *argv):
        with Patched(sys, argv=["stamp_version", *argv]):
            return said(stamp.main)

    def test_the_pieces(self):
        self.assertEqual("9.9.9", stamp.current_version())
        self.assertEqual("// ProtoCore v9.9.9 - " + OWNER_LINE, stamp.copyright_line())
        self.assertEqual("# ProtoCore v1.2.3 - " + OWNER_LINE, stamp.copyright_line("# ", "1.2.3"))
        self.assertEqual(("unowned", -1, ""), stamp.classify(self.at("src")))
        self.assertEqual("owned", stamp.classify(self.at("src", "b.py"))[:2][0])
        self.assertEqual(1, stamp.classify(self.at("src", "b.py"))[1])
        self.assertEqual("generated", stamp.classify(self.at("src", "gen.c"))[0])
        self.assertEqual("unowned", stamp.classify(self.at("src", "plain.c"))[0])
        self.assertEqual("unowned", stamp.classify(self.at("src", "late.c"))[0])
        self.assertIsNone(stamp.stamp_text("no owner here", 0, "9.9.9"))
        self.assertEqual(
            ["src/a.c", "src/b.py", "src/c.md", "src/gen.c", "src/late.c", "src/plain.c"],
            sorted(stamp.rel(path) for path in stamp.walk()),
        )

    def test_the_modes(self):
        status, text = self.run_main("--list")
        self.assertEqual(0, status)
        self.assertIn("version 9.9.9\nin scope (owned source): 3\n", text)
        self.assertIn("generated, stamped by their generator: 1\n  src/gen.c\n", text)
        status, text = self.run_main("--check")
        self.assertEqual(1, status)
        self.assertIn("files missing a version stamp (1):\n  src/a.c\n", text)
        self.assertNotIn("more", text)
        status, text = self.run_main("--write")
        self.assertEqual(0, status)
        self.assertIn("stamped 2 file(s) at v9.9.9 (1 already current, 1 generated skipped)", text)
        with open(self.at("src", "b.py"), encoding="utf-8") as handle:
            self.assertEqual("# ProtoCore v9.9.9 - " + OWNER_LINE, handle.read().split("\n")[1])
        self.assertEqual((0, "all 3 in-scope files carry a version stamp.\n"), self.run_main("--check"))
        self.assertEqual((0, ""), self.run_main("--check", "-q"))
        self.assertEqual((0, ""), self.run_main("--write", "-q", self.at("src", "a.c")))

    def test_many_files_without_a_stamp(self):
        for number in range(42):
            write(self.at("src", "many", "f%02d.c" % number), "// %s\n" % OWNER_LINE)
        status, text = self.run_main("--check")
        self.assertEqual(1, status)
        self.assertIn("files missing a version stamp (43):", text)
        self.assertIn("  ... and 3 more", text)

    def test_the_script(self):
        script = os.path.join(ROOT, "tools", "ci_tooling", "check", "stamp_version.py")
        done = subprocess.run([sys.executable, script, "--check", "-q"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)


class ThePrograms(unittest.TestCase):
    def test_each_guard_runs_as_a_program(self):
        guards = ("check_module_graph", "check_duplicate_symbols", "check_version_sites", "check_frame_specs")
        for name in guards + ("check_src_banned",):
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
