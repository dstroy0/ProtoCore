#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the generators of ci_tooling: each one writes into a small tree in the build folder.

Usage: python -m tools.ci_tooling.generate.test_generators

Each test sets the paths of one generator to its tree, and puts the real paths back after. A last
test runs each generator as a program with --check over the real tree, and that run writes nothing.
"""

import contextlib
import io
import os
import pathlib
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import gen_examples as examples_mod  # noqa: E402
from tools.ci_tooling.generate import gen_interop_matrix as interop  # noqa: E402
from tools.ci_tooling.generate import gen_nav_groups as nav  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_generators")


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


def region_doc(path, region):
    write(path, "# Matrix\n\n%s\n\nold\n\n%s\n" % (region.begin, region.end))


class TheInteropMatrix(unittest.TestCase):
    LISTINGS = {
        "test/servers/peers/*_peer.py": "test/servers/peers/coap_peer.py\ntest/servers/peers/mqtt_peer.py\n",
        "test/performance_benching": "test/performance_benching/a/platformio.ini\ntest/performance_benching/a/x.c\n",
        "src/services": "src/services/iot/coap/coap.c\nsrc/services/iot/coap/coap.h\nsrc/services/top.c\n",
    }

    def listing(self, *argv):
        return self.LISTINGS[argv[-1]]

    def run_in(self, where, *argv):
        doc = os.path.join(where, "docs", "INTEROP_MATRIX.md")
        region_doc(doc, interop.REGION)
        with Patched(interop, ROOT=where, DOC=doc, sh=self.listing), Patched(sys, argv=["gen", *argv]):
            status, text = said(interop.main)
        with open(doc, encoding="utf-8") as handle:
            return status, text, handle.read()

    def test_the_counts(self):
        where = fresh("interop")
        write(os.path.join(where, "test", "penetration_testing", "pc_pentest.py"), "@attack(1)\n@attack(2)\nx\n")
        write(os.path.join(where, interop.FUZZ_SUITE), "void test_a(void)\n{\n}\nvoid test_b(void)\n{\n}\n")
        status, text, doc = self.run_in(where)
        self.assertEqual(0, status)
        self.assertIn("wrote ", text)
        self.assertIn("| Interop peers        |     2 |", doc)
        self.assertIn("| Throughput benches   |     1 |", doc)
        self.assertIn("| Advanced attacks     |     2 |", doc)
        self.assertIn("| Adversarial fuzz     |     2 |", doc)
        self.assertIn("| Service modules      |     1 |", doc)
        self.assertIn("**Peers:** `coap`, `mqtt`", doc)

    def test_a_tree_without_the_suites(self):
        status, text, doc = self.run_in(fresh("interop_bare"), "--check")
        self.assertEqual(1, status)
        self.assertIn("STALE:", text)
        self.assertIn("old", doc)

    def test_the_shell(self):
        self.assertIn("git version", interop.sh("git", "--version"))


class TheNavGroups(unittest.TestCase):
    def test_the_hub_pages(self):
        where = pathlib.Path(fresh("nav")) / "docs" / "nav"
        with Patched(nav, NAV=where):
            status, text = said(nav.main, [])
            self.assertEqual(0, status)
            self.assertIn("docs/nav: 5 hub pages claiming 33 pages", text)
            self.assertTrue((where / "1-start.md").read_text(encoding="utf-8").startswith("# Start here\n"))
            status, text = said(nav.main, ["--check"])
            self.assertEqual(0, status)
            self.assertIn("5 hub pages up to date", text)
            (where / "2-reference.md").write_text("old\n", encoding="utf-8")
            (where / "3-how-it-works.md").unlink()
            status, text = said(nav.main, ["check"])
            self.assertEqual(1, status)
            self.assertIn("(2-reference.md, 3-how-it-works.md)", text)


class TheExamples(unittest.TestCase):
    def test_the_index(self):
        where = fresh("examples")
        examples = os.path.join(where, "examples")
        for group in examples_mod.GROUPS:
            os.makedirs(os.path.join(examples, group[0]))
        write(os.path.join(examples, "Foundation", "Basic", "README.md"), "# Basic\n")
        write(os.path.join(examples, "Foundation", "notes", "plan.txt"), "x\n")
        write(os.path.join(examples, "Foundation", "loose.md"), "x\n")
        write(os.path.join(examples, "L4-Transport", "Cbor", "README.md"), "# Cbor\n")
        write(os.path.join(examples, "L4-Transport", "alpha", "README.md"), "# alpha\n")
        doc = os.path.join(where, "EXAMPLES.md")
        region = examples_mod.REGION
        write(doc, "ProtoCore ships 1 runnable examples.\n\n%s\n\nold\n\n%s\n" % (region.begin, region.end))
        with Patched(examples_mod, EXAMPLES_DIR=examples, EXAMPLES_MD=doc):
            with Patched(sys, argv=["gen", "--check"]):
                self.assertEqual(1, said(examples_mod.main)[0])
            with Patched(sys, argv=["gen"]):
                self.assertEqual(0, said(examples_mod.main)[0])
            with Patched(sys, argv=["gen", "--check"]):
                self.assertEqual(0, said(examples_mod.main)[0])
        with open(doc, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("ProtoCore ships 3 runnable examples.", text)
        self.assertIn("<details open>\n<summary>CORE · Foundation · 1 examples</summary>", text)
        self.assertIn("<details>\n<summary>L4 · Transport · 2 examples</summary>", text)
        self.assertIn('- @subpage md_examples_2L4-Transport_2alpha_2README "alpha"', text)
        self.assertIn('- @subpage md_examples_2L4-Transport_2Cbor_2README "CBOR"', text)
        self.assertLess(text.index("_2alpha_2"), text.index("_2Cbor_2"))
        self.assertNotIn("notes", text)


class ThePrograms(unittest.TestCase):
    def test_each_generator_runs_as_a_program(self):
        for module in (interop, nav, examples_mod):
            with Patched(sys, argv=[module.__file__, "--check"]):
                with self.assertRaises(SystemExit) as stop:
                    said(runpy.run_path, module.__file__, None, "__main__")
            self.assertIn(stop.exception.code, (0, 1), module.__name__)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
