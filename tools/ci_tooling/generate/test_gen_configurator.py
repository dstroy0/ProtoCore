#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_configurator.

Usage: python tools/ci_tooling/generate/test_gen_configurator.py

Each test points the tool at two config headers and a page under build/test_gen_configurator/.
Stand-ins for the taxonomy functions give the feature groups.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import gen_configurator as gc

WORK = os.path.join(ROOT, "build", "test_gen_configurator")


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
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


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


def lines(*rows):
    return "\n".join(rows) + "\n"


DASHES = "// " + "-" * 30
CONFIG = lines(
    "#ifndef PROTOCORE_CONFIG_H",
    "#define PROTOCORE_CONFIG_H",
    DASHES,
    "// Transport (PROTOCORE_ENABLE_HTTP) - the web",
    DASHES,
    "/**",
    " * @brief Serve HTTP. More detail.",
    " * It requires PROTOCORE_ENABLE_TCP and PROTOCORE_ENABLE_HTTP.",
    " */",
    "#ifndef PROTOCORE_ENABLE_HTTP",
    "#define PROTOCORE_ENABLE_HTTP 1",
    "#endif",
    "/* TCP one line. */",
    "#ifndef PROTOCORE_ENABLE_TCP",
    "#define PROTOCORE_ENABLE_TCP 0",
    "#endif",
    "#ifndef PROTOCORE_ENABLE_TCP",
    "#define PROTOCORE_ENABLE_TCP 1",
    "#endif",
    DASHES,
    DASHES,
    DASHES,
    DASHES,
    "//",
    DASHES,
    "// A plain hint.",
    "#ifndef PROTOCORE_ENABLE_WS",
    "#define PROTOCORE_ENABLE_WS 1u",
    "#endif",
    "#if PROTOCORE_ENABLE_WS && !PROTOCORE_ENABLE_HTTP",
    "#endif",
    "#if PROTOCORE_ENABLE_WS && !PROTOCORE_ENABLE_HTTP",
    "#endif",
    "#if PROTOCORE_ENABLE_WS && !PROTOCORE_ENABLE_GONE",
    "#endif",
    "#if PROTOCORE_ENABLE_HTTP && !PROTOCORE_ENABLE_TCP",
    "#endif",
    "#if PROTOCORE_ENABLE_TCP && !PROTOCORE_ENABLE_TCP",
    "#endif",
    "#ifndef PROTOCORE_ENABLE_HTTP_EXTRA",
    "#define PROTOCORE_ENABLE_HTTP_EXTRA 0",
    "#endif",
    "#endif",
)
SIZING = lines(
    "#ifndef PROTOCORE_BUFFER_SIZING_H",
    "#define PROTOCORE_BUFFER_SIZING_H",
    "#ifndef PROTOCORE_CONFIG_H",
    '#error "include protocore_config.h"',
    "#endif",
    "/** @brief Max conns. */",
    "#ifndef MAX_CONNS",
    "#define MAX_CONNS 8 ///< a trailing note",
    "#endif",
    "#ifndef MAX_CONNS",
    "#define MAX_CONNS 9",
    "#endif",
    "#if PROTOCORE_ENABLE_WS",
    "/** @brief */",
    "#ifndef PROTOCORE_WS_FRAME_MAX",
    "#define PROTOCORE_WS_FRAME_MAX 0x400 ///< frame cap",
    "#endif",
    "#endif",
    "#if PROTOCORE_ENABLE_NOPE",
    "#ifndef PROTOCORE_HTTP_HDR_MAX",
    "#define PROTOCORE_HTTP_HDR_MAX 512u",
    "#endif",
    "#endif",
    "#ifdef ARDUINO",
    "#ifndef PROTOCORE_HTTP",
    "#define PROTOCORE_HTTP (1 + 2)",
    "#endif",
    "#endif",
    "int code_line;",
    "#ifndef PROTOCORE_ODD",
    "#define PROTOCORE_OTHER 1",
    "#endif",
    "#endif",
    "#endif",
    DASHES,
    "#ifndef PROTOCORE_LAST",
)
FEATURES = [
    {"name": "Prose", "flag": None, "desc": ""},
    {"name": "Other", "flag": "OTHER_X", "desc": ""},
    {"name": "Web", "flag": "PROTOCORE_ENABLE_HTTP", "desc": "The web server. Long text."},
    {"name": "Sockets", "flag": "PROTOCORE_ENABLE_WS", "desc": ""},
]
GROUPS = {"Web": "L7 Web", "Sockets": "L7 Sockets"}


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        self.config = put(os.path.join(self.where, "protocore_config.h"), CONFIG)
        self.sizing = put(os.path.join(self.where, "buffer_sizing.h"), SIZING)
        self.out = os.path.join(self.where, "configurator.html")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(gc, CONFIG=self.config, SIZING=self.sizing, OUT=self.out, ROOT=self.where))
        self.stack.enter_context(
            patched(
                gc.tax,
                parse_features=lambda: FEATURES,
                group_of=GROUPS.get,
                group_order=lambda: ["L4 Transport", "L7 Web"],
            )
        )

    def tearDown(self):
        self.stack.close()


class TheHelpers(unittest.TestCase):
    def test_each_helper(self):
        self.assertEqual("One.", gc.clean_brief("@brief  One.  Two."))
        self.assertEqual("No stop", gc.clean_brief("No stop"))
        self.assertEqual("Transport", gc.title_of("// Transport (PROTOCORE_ENABLE_HTTP) - the web"))
        self.assertEqual("Plain", gc.title_of("// Plain"))
        self.assertEqual(("hex", "int", "int", "other"), tuple(map(gc.value_kind, ("0x1Fu", "-4", "8UL", "(1)"))))
        self.assertEqual("HTTP", gc.feature_suffix("PROTOCORE_ENABLE_HTTP"))

    def test_resolve_group(self):
        self.assertEqual("a", gc.resolve_group("HTTP", {"HTTP": "a"}))
        self.assertEqual("b", gc.resolve_group("HTTP_EXTRA_Z", {"HTTP": "a", "HTTP_EXTRA": "b"}))
        self.assertEqual("b", gc.resolve_group("HTTP_EXTRA_Z", {"HTTP_EXTRA": "b", "HTTP": "a"}))
        self.assertEqual(gc.CORE_GROUP, gc.resolve_group("TCP", {"HTTP": "a"}))


class TheParse(InATree):
    def test_parse(self):
        parsed = gc.parse((self.config, self.sizing))
        self.assertEqual(
            ["PROTOCORE_ENABLE_HTTP", "PROTOCORE_ENABLE_TCP", "PROTOCORE_ENABLE_WS", "PROTOCORE_ENABLE_HTTP_EXTRA"],
            parsed["order_feat"],
        )
        http, tcp, ws, extra = (parsed["features"][n] for n in parsed["order_feat"])
        self.assertEqual(
            ("HTTP", 1, "Serve HTTP.", "Transport", ["TCP"]),
            tuple(http[k] for k in ("label", "default", "desc", "group", "prose_req")),
        )
        self.assertEqual((0, "TCP one line."), (tcp["default"], tcp["desc"]))
        self.assertEqual((1, "A plain hint.", "Transport"), (ws["default"], ws["desc"], ws["group"]))
        self.assertEqual("", extra["desc"])
        self.assertEqual(
            ["MAX_CONNS", "PROTOCORE_WS_FRAME_MAX", "PROTOCORE_HTTP_HDR_MAX", "PROTOCORE_HTTP"], parsed["order_knob"]
        )
        knobs = parsed["knobs"]
        self.assertEqual(
            ("8", "int", "Max conns.", None), tuple(knobs["MAX_CONNS"][k] for k in ("default", "kind", "desc", "owner"))
        )
        self.assertEqual(
            ("0x400", "hex", "frame cap", "WS"),
            tuple(knobs["PROTOCORE_WS_FRAME_MAX"][k] for k in ("default", "kind", "desc", "owner")),
        )
        self.assertEqual("HTTP", knobs["PROTOCORE_HTTP_HDR_MAX"]["owner"])
        self.assertEqual(("other", "HTTP"), (knobs["PROTOCORE_HTTP"]["kind"], knobs["PROTOCORE_HTTP"]["owner"]))
        self.assertEqual({"WS": ["HTTP", "GONE"], "HTTP": ["TCP"], "TCP": ["TCP"]}, parsed["deps"])
        open_comment = put(os.path.join(self.where, "open.h"), "/* a comment that the file\n * never closes\n")
        self.assertEqual({}, gc.parse((open_comment,))["features"])


class TheModel(InATree):
    def test_build_model(self):
        model = gc.build_model(gc.parse((self.config, self.sizing)))
        self.assertEqual(["L7 Web", "L7 Sockets", gc.CORE_GROUP], model["groups"])
        http, tcp, ws, extra = model["features"]
        self.assertEqual(("The web server.", "L7 Web", ["TCP"]), (http["desc"], http["group"], http["requires"]))
        self.assertEqual(["PROTOCORE_HTTP_HDR_MAX", "PROTOCORE_HTTP"], [k["name"] for k in http["knobs"]])
        self.assertEqual((gc.CORE_GROUP, []), (tcp["group"], tcp["requires"]))
        self.assertEqual(
            ("A plain hint.", ["HTTP"], ["PROTOCORE_WS_FRAME_MAX"]),
            (ws["desc"], ws["requires"], [k["name"] for k in ws["knobs"]]),
        )
        self.assertEqual("L7 Web", extra["group"])
        self.assertEqual(["MAX_CONNS"], [k["name"] for k in model["core"]])

    def test_no_core_group_without_a_core_feature(self):
        put(self.config, CONFIG.replace("PROTOCORE_ENABLE_TCP", "PROTOCORE_ENABLE_HTTP_TCP"))
        self.assertNotIn(gc.CORE_GROUP, gc.build_model(gc.parse((self.config, self.sizing)))["groups"])

    def test_the_page(self):
        html, model = gc.generate()
        self.assertNotIn("__DATA__", html)
        self.assertIn(json.dumps(model, separators=(",", ":")), html)


class TheProgram(InATree):
    def test_main_checks_and_writes(self):
        self.assertEqual(
            (1, "configurator.html is stale; run: python -m tools.ci_tooling.generate.gen_configurator\n"),
            said(gc.main, ["--check"]),
        )
        code, out = said(gc.main, [])
        self.assertEqual((0, "wrote configurator.html: 4 features, 4 knobs (1 core), 3 groups\n"), (code, out))
        self.assertEqual((0, "configurator.html up to date\n"), said(gc.main, ["--check"]))


class TheRepo(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(gc.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
