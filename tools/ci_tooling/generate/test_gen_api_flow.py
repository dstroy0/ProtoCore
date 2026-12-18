#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_api_flow.

Usage: python tools/ci_tooling/generate/test_gen_api_flow.py

Each test points the tool at a header, a protocol registry, a presentation tree and two documents
under build/test_gen_api_flow/.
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

from tools.ci_tooling.generate import gen_api_flow as gaf
from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_gen_api_flow")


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


HEADER = "\n".join(
    (
        "/** A note with braces { } and on_hidden(int); */",
        "// void on_line(int);",
        "void on(const char *p,",
        "        int (*h)(void));",
        "void set_port(int p);",
        "void tls_key(const char *k);",
        "void enable_x(void) const;",
        "void begin(void);",
        "void handle(void);",
        "void send(int code);",
        "void send(int code);",
        "void serve_file_internal(void);",
        "int other_fn(void);",
        "if (x);",
        "",
    )
)
REGISTRY = "register_if(PROTO_HTTP, http_begin); // always present\nregister_if(PROTO_MQTT, mqtt_begin);\n"


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        header = put(os.path.join(self.where, "protocore.h"), HEADER)
        registry = put(os.path.join(self.where, "protocore_builtins.c"), REGISTRY)
        pres = os.path.join(self.where, "presentation")
        for name in ("tls", "json", "cbor"):
            os.makedirs(os.path.join(pres, name))
        put(os.path.join(pres, "notes.txt"), "x\n")
        self.readme = os.path.join(self.where, "README.md")
        self.arch = os.path.join(self.where, "ARCHITECTURE.md")
        self.diagrams = os.path.join(self.where, "diagrams")
        region = dr.Region(self.readme, "API FLOW", gaf.TOOL)
        detail = dr.Region(self.arch, "API FLOW DETAIL", gaf.TOOL)
        for path, r in ((self.readme, region), (self.arch, detail)):
            put(path, "%s\nold\n%s\n" % (r.begin, r.end))
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(
                gaf,
                API_H=header,
                PROTO_CPP=registry,
                PRESENTATION=pres,
                README=self.readme,
                ARCH=self.arch,
                REGION=region,
                REGION_DETAIL=detail,
                DIAGRAMS=self.diagrams,
            )
        )

    def tearDown(self):
        self.stack.close()


class TheSources(InATree):
    def test_public_methods(self):
        self.assertEqual(
            {
                "Register": ["on"],
                "Configure": ["set_port", "tls_key", "enable_x"],
                "Run": ["begin", "handle"],
                "Respond": ["send"],
            },
            gaf.public_methods(),
        )

    def test_protocols_and_modules(self):
        self.assertEqual([("HTTP", True), ("MQTT", False)], gaf.protocols())
        self.assertEqual(["cbor", "json", "tls"], gaf.presentation_modules())
        with patched(gaf, PRESENTATION=os.path.join(self.where, "absent")):
            self.assertEqual([], gaf.presentation_modules())


class TheLabels(unittest.TestCase):
    def test_label(self):
        self.assertEqual("T<br/>-", gaf.label("T", []))
        self.assertEqual("T<br/>a() / b()<br/>+1 more", gaf.label("T", ["a", "b", "c"]))
        self.assertEqual("T<br/>a()", gaf.label("T", ["a"]))
        self.assertEqual("T<br/>-", gaf.label("T", [], cap=None))
        self.assertEqual("T<br/>a() / b() / c()<br/>d()", gaf.label("T", ["a", "b", "c", "d"], cap=None))

    def test_short_and_picture(self):
        self.assertEqual("a / b / +1", gaf.short(["a", "b", "c"], cap=2))
        self.assertEqual("a / b", gaf.short(["a", "b"]))
        self.assertEqual('<img alt="x" src="d/n.svg">', gaf.picture("n", "x", "d"))
        self.assertEqual(
            '<a href="d/n.svg" title="Open the request-lifecycle diagram full size">\n'
            '  <img alt="x" src="d/n.svg" width="9">\n</a>',
            gaf.picture("n", "x", "d", width=9, zoom=True),
        )


class TheChart(InATree):
    def test_the_simple_chart(self):
        chart = gaf.mermaid()
        self.assertIn('cfg["2 Set options<br/>set_port() / tls_key()<br/>+1 more"]', chart)
        self.assertIn("ProtoHandler seam<br/>HTTP / MQTT", chart)
        self.assertIn("linkStyle 17,18,19,20,21 stroke:#10b981", chart)
        self.assertNotIn("mods", chart)

    def test_the_detailed_chart(self):
        chart = gaf.mermaid(detailed=True)
        self.assertIn('cfg["2 Set options<br/>set_port() / tls_key() / enable_x()"]', chart)
        self.assertIn('mods["All L6 presentation modules (3)<br/>cbor / json / tls"]', chart)
        self.assertIn("  tls -.- mods", chart)
        self.assertIn("  class tls,parser,h2,h3,mods l6;", chart)

    def test_main_writes_and_checks(self):
        self.assertEqual(1, gaf.main(["--check"]))
        self.assertEqual(0, gaf.main([]))
        self.assertEqual(0, gaf.main(["--check"]))
        self.assertEqual(["api_flow.mmd", "api_flow_detail.mmd"], sorted(os.listdir(self.diagrams)))
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn('src="docs/diagrams/api_flow.svg" width="460"', fh.read())


class TheProgram(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(gaf.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
