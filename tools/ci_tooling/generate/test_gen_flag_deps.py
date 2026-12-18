#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_flag_deps.

Usage: python tools/ci_tooling/generate/test_gen_flag_deps.py

Each test points the tool at a config tree, a README and a diagrams directory under
build/test_gen_flag_deps/.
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

from tools.ci_tooling.generate import gen_flag_deps as gfd
from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_gen_flag_deps")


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


def lines(*rows):
    return "\n".join(rows) + "\n"


CONFIG = lines(
    "#ifndef PROTOCORE_CONFIG_H",
    "#define PROTOCORE_CONFIG_H",
    '#include "config/deps.h"',
    '#include "config/deps.h"',
    '#include "config/absent.h"',
    "#endif",
)
DEPS = lines(
    "#define PROTOCORE_ENABLE_MQTT_NEEDS_TCP PROTOCORE_ENABLE_TCP",
    "#define PROTOCORE_ENABLE_SELF_NEEDS_SELF 1",
    "#define PROTOCORE_ENABLE_NEEDS_X 1",
    "#define PROTOCORE_ENABLE_A_NEEDS_ 1",
    "#define PROTOCORE_ENABLE_WSS_NEEDS_TLS PROTOCORE_ENABLE_TLS",
    "#define PROTOCORE_ENABLE_H2_NEEDS_TLS PROTOCORE_ENABLE_TLS",
    "#define PROTOCORE_ENABLE_H2_NEEDS_TCP PROTOCORE_ENABLE_TCP",
    "#define PROTOCORE_ENABLE_SSE_NEEDS_TCP PROTOCORE_ENABLE_TCP",
    "#define PROTOCORE_ENABLE_SSE_NEEDS_HTTP PROTOCORE_ENABLE_HTTP",
    "#if PROTOCORE_ENABLE_CHAT",
    "#if !PROTOCORE_ENABLE_HTTP",
    '#error "CHAT requires HTTP"',
    "#endif",
    "#endif",
    "#if PROTOCORE_ENABLE_CIA && !PROTOCORE_ENABLE_CIA_NEEDS_CAN && !PROTOCORE_ENABLE_CIA && !PROTOCORE_X",
    '#error "CIA needs CAN"',
    "#endif",
    "#if !PROTOCORE_ENABLE_OFF",
    '#error "no positive term"',
    "#endif",
    "#if PROTOCORE_ENABLE_H3 && PROTOCORE_H3_POOL > 4096 && !PROTOCORE_H3_POOL_IN_PSRAM && !PROTOCORE_H3_ACK_PSRAM",
    '#error "the H3 pool wants PSRAM \\',
    '  or an opt-out"',
    "#endif",
    "#if PROTOCORE_ENABLE_H4 && !PROTOCORE_H4_IN_PSRAM && !PROTOCORE_ENABLE_TCP",
    '#error "H4 PSRAM"',
    "#endif",
    "#if PROTOCORE_ENABLE_SSH && !PROTOCORE_ENABLE_OIDC",
    '#error "stack floor"',
    "#endif",
    "#ifdef FOO",
    "#elif PROTOCORE_ENABLE_ZED",
    "#define PROTOCORE_ENABLE_DER 1",
    "#else",
    "#define PROTOCORE_ENABLE_DER2 1",
    "#endif",
    "#if PROTOCORE_ENABLE_P || PROTOCORE_ENABLE_Q || PROTOCORE_ENABLE_PQ",
    "#define PROTOCORE_ENABLE_PQ 1",
    "#define PROTOCORE_ENABLE_PLAIN 0",
    "#endif",
    "#elif stray",
    "#else",
    "#endif",
)
HARD = {
    ("TCP", "MQTT"),
    ("TLS", "WSS"),
    ("TLS", "H2"),
    ("TCP", "H2"),
    ("TCP", "SSE"),
    ("HTTP", "SSE"),
    ("HTTP", "CHAT"),
}


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        self.config = put(os.path.join(self.where, "src/protocore_config.h"), CONFIG)
        put(os.path.join(self.where, "src/config/deps.h"), DEPS)
        self.readme = os.path.join(self.where, "README.md")
        self.region = dr.Region(self.readme, "FLAG DEPS", dr.tool_id(gfd.__file__))
        put(self.readme, "%s\nold\n%s\n" % (self.region.begin, self.region.end))
        self.diagrams = os.path.join(self.where, "diagrams")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(
                gfd,
                ROOT=self.where,
                CONFIG_H=self.config,
                README=self.readme,
                REGION=self.region,
                DIAGRAMS=self.diagrams,
            )
        )

    def tearDown(self):
        self.stack.close()


class TheParse(InATree):
    def test_config_text_puts_each_include_in_once(self):
        text = gfd.config_text()
        self.assertEqual(1, text.count("MQTT_NEEDS_TCP"))
        self.assertIn('#include "config/absent.h"', text)

    def test_parse_guards(self):
        hard, resource, derived = gfd.parse_guards(gfd.config_text())
        self.assertEqual(HARD, hard)
        self.assertEqual({("H3", "PROTOCORE_H3_POOL gt 4096"), ("H4", "")}, resource)
        self.assertEqual({("ZED", "DER"), ("P", "PQ"), ("Q", "PQ")}, derived)
        self.assertEqual((hard, resource, derived), gfd.parse_guards(DEPS))
        self.assertEqual(
            'error "the H3 pool wants PSRAM \\ or an opt-out"',
            gfd.error_message(['#error "the H3 pool wants PSRAM \\', '  or an opt-out"'], 0)[1:],
        )
        self.assertEqual("#error x \\", gfd.error_message(["#error x \\"], 0))

    def test_the_trees(self):
        tree, extra = gfd.primary_tree({p for p in HARD if p[0] != "TLS"})
        self.assertEqual([("HTTP", "CHAT"), ("HTTP", "SSE"), ("TCP", "H2"), ("TCP", "MQTT")], tree)
        self.assertEqual({"TCP": ["SSE"]}, extra)
        tree, parents, tls_children, nodes = gfd.flag_tree(HARD)
        self.assertEqual(({"HTTP", "TCP"}, {"WSS", "H2"}), (parents, tls_children))
        self.assertEqual({"TCP", "MQTT", "TLS", "WSS", "H2", "HTTP", "SSE", "CHAT"}, nodes)

    def test_dot(self):
        light = gfd.dot(HARD, "light")
        self.assertIn('  rankdir=LR; bgcolor="white";', light)
        self.assertIn('  TCP [label="TCP", fillcolor="#d6f2e0", color="#2f9e5f",', light)
        self.assertIn('tooltip="PROTOCORE_ENABLE_TCP - enables 2"];', light)
        self.assertIn('tooltip="PROTOCORE_ENABLE_H2 - needs TCP"];', light)
        self.assertIn('<TD BGCOLOR="#2f9e5f"><FONT COLOR="white" POINT-SIZE="8.5">TLS</FONT></TD>', light)
        self.assertIn('tooltip="PROTOCORE_ENABLE_WSS"];', light)
        self.assertIn("  TCP -> MQTT;\n", light)
        self.assertIn('bgcolor="#0d1117"', gfd.dot(HARD, "dark"))


class TheBlock(InATree):
    def test_the_block_and_the_diagram_files(self):
        for stale in ("flag_deps.light.dot", "flag_deps.dark.png", "flag_deps.mmd"):
            put(os.path.join(self.diagrams, stale), "old\n")
        block = gfd.build_block()
        self.assertEqual(["flag_deps.dot"], os.listdir(self.diagrams))
        self.assertIn("> Not drawn (thus no two lines of the graph cross): **`PROTOCORE_ENABLE_SSE`** also need", block)
        self.assertIn("| `PROTOCORE_ENABLE_ZED` | `PROTOCORE_ENABLE_DER` |", block)
        self.assertIn("| `PROTOCORE_ENABLE_H3` | PROTOCORE_H3_POOL gt 4096 |", block)
        self.assertIn("| `PROTOCORE_ENABLE_H4` | PSRAM pool |", block)
        self.assertTrue(block.endswith("_7 hard dependencies, 2 PSRAM gates, 3 derived flags._"))

    def test_a_plain_block(self):
        put(os.path.join(self.where, "src/config/deps.h"), "#define PROTOCORE_ENABLE_MQTT_NEEDS_TCP 1\n")
        block = gfd.build_block()
        self.assertNotIn("<details>", block)
        self.assertNotIn("Not drawn", block)
        self.assertTrue(block.endswith("_1 hard dependencies, 0 PSRAM gates, 0 derived flags._"))

    def test_no_edge_stops_the_run(self):
        put(os.path.join(self.where, "src/config/deps.h"), "#define PROTOCORE_ENABLE_X 1\n")
        with self.assertRaisesRegex(SystemExit, "the config tree gave no hard dependency edge"):
            gfd.build_block()

    def test_main(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(1, gfd.main(["--check"]))
            self.assertEqual(0, gfd.main([]))
            self.assertEqual(0, gfd.main(["--check"]))
        self.assertIn("_7 hard dependencies", read(self.readme))


class TheRepo(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(gfd.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
