#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the feature taxonomy and the generators that read docs/FEATURES.md through it.

Usage: python tools/ci_tooling/generate/test_feature_generators.py

A generator writes into build/test_feature_generators/, and a test compares that file with the
tracked one. A small FEATURES.md under the same folder gives each case that the real file does not.
"""

import contextlib
import io
import os
import re
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import gen_doxygen_features as gdf
from tools.ci_tooling.generate import gen_feature_tables as gft
from tools.ci_tooling.generate import gen_features_page as gfp
from tools.ci_tooling.generate import gen_features_tree as gfr
from tools.ci_tooling.lib import doc_region as dr
from tools.ci_tooling.lib import feature_taxonomy as tax

WORK = os.path.join(ROOT, "build", "test_feature_generators")

SMALL = """# Features

## SSH
`PROTOCORE_ENABLE_SSH`

Secure shell.

More words.

## Routing

Always on.
## Novel Thing
`PROTOCORE_ENABLE_NOVEL`
"""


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


class TheTaxonomy(unittest.TestCase):
    def test_parse_reads_each_heading(self):
        path = put(os.path.join(fresh("parse"), "FEATURES.md"), SMALL)
        self.assertEqual(
            [
                {"name": "SSH", "flag": "PROTOCORE_ENABLE_SSH", "desc": "Secure shell. More words.", "anchor": "ssh"},
                {"name": "Routing", "flag": None, "desc": "Always on.", "anchor": "routing"},
                {"name": "Novel Thing", "flag": "PROTOCORE_ENABLE_NOVEL", "desc": "", "anchor": "novel-thing"},
            ],
            tax.parse_features(path),
        )
        put(path, "## Last")
        self.assertEqual([{"name": "Last", "flag": None, "desc": "", "anchor": "last"}], tax.parse_features(path))

    def test_the_groups(self):
        self.assertEqual("Session (L5)", tax.group_of("SSH"))
        self.assertEqual("Web & HTTP", tax.group_of("Routing"))
        self.assertEqual(tax.OTHER_GROUP, tax.group_of("Novel Thing"))
        self.assertIsNone(tax.category_of("Novel Thing"))
        self.assertEqual(6 + len(tax.CATEGORY_ORDER) + 1, len(tax.group_order()))
        self.assertEqual("ads-beckhoff-x", tax.github_anchor(" ADS (Beckhoff) x "))
        self.assertEqual("&lt;a&gt; &amp; &quot;", tax.html_escape('<a> & "'))
        self.assertTrue(tax.parse_features())


class ThePage(unittest.TestCase):
    def test_clamp(self):
        self.assertEqual(("short", ""), gfp.clamp(" short "))
        sentence = "A" * 200 + ". " + "b " * 100
        lead, rest = gfp.clamp(sentence)
        self.assertEqual(("A" * 200 + ".", "b " * 99 + "b"), (lead, rest))
        words = "word " * 80
        lead, rest = gfp.clamp(words)
        self.assertTrue(len(lead) <= 260 and lead.endswith("word") and rest.startswith("word"))
        self.assertEqual(" ".join(words.split()), lead + " " + rest)

    def test_write_matches_the_tree_and_check_follows(self):
        out = os.path.join(fresh("page"), "features.html")
        with patched(gfp, OUT=out):
            with argv("--check"):
                code, _, err = said(gfp.main)
            self.assertEqual(1, code)
            self.assertIn("is out of date", err)
            with argv():
                code, text, _ = said(gfp.main)
            self.assertEqual(0, code)
            self.assertIn(" features in ", text)
            with argv("check"):
                self.assertEqual(0, said(gfp.main)[0])
        self.assertEqual(read(os.path.join(ROOT, "docs", "features.html")), read(out))


class TheTree(unittest.TestCase):
    def test_write_matches_the_tree_and_check_follows(self):
        out = os.path.join(fresh("tree"), "features_map.mmd")
        with patched(gfr, OUT=out):
            with argv("--check"):
                self.assertEqual(1, said(gfr.main)[0])
            with argv():
                code, text, _ = said(gfr.main)
            self.assertEqual(0, code)
            self.assertIn(" nodes mapping ", text)
            with argv("--check"):
                self.assertEqual(0, said(gfr.main)[0])
        self.assertEqual(read(os.path.join(ROOT, "docs", "diagrams", "features_map.mmd")), read(out))

    def test_an_empty_layer_has_no_box(self):
        out = os.path.join(fresh("tree_small"), "features_map.mmd")
        features = put(os.path.join(WORK, "tree_small", "FEATURES.md"), SMALL)
        with patched(gfr, OUT=out), patched(tax, FEATURES_MD=features), argv():
            said(gfr.main)
        text = read(out)
        self.assertIn("Session (L5)", text)
        self.assertNotIn("Network (L3)", text)
        self.assertEqual("n_a_b", gfr.nid("a b"))
        self.assertEqual("x" * 25 + "…", gfr.pad("x" * 30))


class TheTables(unittest.TestCase):
    def test_render_table_pads_the_last_row(self):
        text = gft.render_table("T & T", [("SSH", 'say "hi"')], "docs/FEATURES.md")
        self.assertIn('<th colspan="5" align="left">T &amp; T</th>', text)
        self.assertIn('<a href="docs/FEATURES.md#ssh" title="say &quot;hi&quot;">SSH</a>', text)
        self.assertEqual(4, text.count('<td align="left" width="20%"></td>'))

    def test_each_map_must_name_real_headings(self):
        for values, message in (
            ({"LAYER_MEMBERS": {"Foundation": {"Nope"}}}, "LAYER_MEMBERS headings not found"),
            ({"CATEGORY_MEMBERS": {"X": {"Nope"}}}, "CATEGORY_MEMBERS headings not found"),
            ({"CATEGORY_MEMBERS": {"X": {"SSH"}}}, re.escape("are not Application-layer features: ['SSH']")),
        ):
            with patched(gft, **values), self.assertRaisesRegex(SystemExit, message):
                gft.build_block("FEATURES.md")

    def test_a_layer_with_no_feature_has_no_row(self):
        features = put(os.path.join(fresh("tables_small"), "FEATURES.md"), SMALL)
        with patched(gft, FEATURES_MD=features, LAYER_MEMBERS={}, CATEGORY_MEMBERS={}):
            block = gft.build_block("docs/FEATURES.md")
        self.assertIn("**3 features**", block)
        self.assertIn("| **Session (L5)** | 1 | SSH |", block)
        self.assertNotIn("Network (L3)", block)
        self.assertIn('src="docs/diagrams/features_map.svg"', block)

    def test_each_flag_needs_an_entry(self):
        where = fresh("tables_flags")
        config = put(os.path.join(where, "protocore_config.h"), "#define PROTOCORE_ENABLE_NOVEL 0\n")
        features = put(os.path.join(where, "FEATURES.md"), "## Other\n`PROTOCORE_ENABLE_OTHER`\n")
        with patched(gft, CONFIG_H=config, FEATURES_MD=features):
            with self.assertRaisesRegex(SystemExit, r"missing entries .* \['PROTOCORE_ENABLE_NOVEL'\]"):
                gft.check_flag_coverage()

    def test_main_writes_both_readmes_and_check_follows(self):
        where = fresh("tables_main")
        region = dr.Region("x", "FEATURE TABLES", dr.tool_id(gft.__file__))
        targets = {}
        for name, prefix in gft.TARGETS.items():
            copy = os.path.join(where, os.path.relpath(name, ROOT))
            put(copy, "# Top\n\n%s\nold\n%s\n" % (region.begin, region.end))
            targets[copy] = prefix
        with patched(gft, TARGETS=targets):
            with argv("--check"), self.assertRaises(SystemExit) as stopped:
                said(gft.main)
            self.assertEqual(1, stopped.exception.code)
            with argv():
                said(gft.main)
            with argv("--check"):
                self.assertIsNone(said(gft.main)[0])
        for name, copy in zip(gft.TARGETS, targets):
            real = read(name)
            begin = real.index(region.begin)
            end = real.index(region.end)
            self.assertIn(real[begin:end], read(copy))


class TheDoxyfile(unittest.TestCase):
    def setUp(self):
        self.root = fresh(self.id().rsplit(".", 1)[-1])
        put(
            os.path.join(self.root, "src", "protocore_config.h"),
            "#ifndef PROTOCORE_ENABLE_B\n#ifndef PROTOCORE_ENABLE_A\n",
        )
        put(os.path.join(self.root, "src", "config", "z", "x.h"), "# ifndef PROTOCORE_ENABLE_C_NEEDS_D\n")
        put(os.path.join(self.root, "src", "config", "y.h"), "#  ifndef PROTOCORE_ENABLE_E\n")
        put(os.path.join(self.root, "src", "config", "y.txt"), "#ifndef PROTOCORE_ENABLE_F\n")
        self.doxyfile = put(
            os.path.join(self.root, "docs", "Doxyfile"), "A = 1\n%s\nold\n%s\nB = 2\n" % (gdf.BEGIN, gdf.END)
        )
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gdf, ROOT=self.root, DOXYFILE=self.doxyfile))

    def tearDown(self):
        self.stack.close()

    def test_flags_and_render(self):
        self.assertEqual(["PROTOCORE_ENABLE_A", "PROTOCORE_ENABLE_B", "PROTOCORE_ENABLE_E"], gdf.flags())
        self.assertEqual(
            "%s\nPREDEFINED            += A:=1 \\\n                         B:=1\n%s" % (gdf.BEGIN, gdf.END),
            gdf.render(["A", "B"]),
        )

    def test_check_write_and_unchanged(self):
        code, _, err = said(gdf.main, ["--check"])
        self.assertEqual((1, "STALE: docs/Doxyfile feature flags are out of date\n"), (code, err))
        self.assertEqual((0, "wrote docs/Doxyfile: feature flags\n", ""), said(gdf.main, []))
        self.assertEqual((0, "docs/Doxyfile: feature flags up to date\n", ""), said(gdf.main, ["--check"]))
        self.assertEqual((0, "docs/Doxyfile: unchanged\n", ""), said(gdf.main, []))
        self.assertIn("B = 2\n", read(self.doxyfile))

    def test_a_doxyfile_with_no_region_stops(self):
        put(self.doxyfile, "A = 1\n")
        with self.assertRaisesRegex(SystemExit, "holds no doxygen_features region"):
            gdf.main([])


class ThePrograms(unittest.TestCase):
    def test_each_generator_runs_as_main_on_the_tree(self):
        for module in (gdf, gft, gfp, gfr):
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
