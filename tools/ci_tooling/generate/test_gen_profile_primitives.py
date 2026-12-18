#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_profile_primitives.

Usage: python tools/ci_tooling/generate/test_gen_profile_primitives.py

Each test points the tool at a source tree and a profile header under
build/test_gen_profile_primitives/. A stand-in for gen_modules.declared gives the module declarations.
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

from tools.ci_tooling.generate import gen_profile_primitives as gpp

WORK = os.path.join(ROOT, "build", "test_gen_profile_primitives")
SHA1, BASE64, RNG = "PROTOCORE_ENABLE_SHA1", "PROTOCORE_ENABLE_BASE64", "PROTOCORE_ENABLE_RNG"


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


DECL = {
    "sha1": {"gate": SHA1, "dir": "src/sha1"},
    "b64": {"gate": BASE64, "dir": "src/b64"},
    "ws": {"gate": "PROTOCORE_ENABLE_WS OPT 2", "dir": "src/ws"},
    "app": {"gate": None, "dir": "src/app"},
    "other": {"gate": "PROTOCORE_ENABLE_OTHER", "dir": "src/other"},
}
SHA1_H = lines(
    "#ifndef SHA1_H",
    "#define SHA1_H",
    "#define SHA1_DIGEST 20 // a note",
    "#define ABC 1",
    "#define EMBED_SHA1 1",
    "typedef struct",
    "{",
    "    int word;",
    "} Sha1Context;",
    "typedef void (*sha1_cb)(void);",
    "void sha1_hash(const void *data);",
    "extern const Sha1Context sha1_zero;",
    "PROTOCORE_NS const HashNs sha1_ns;",
    "/* void sha1_hidden(void); */",
    "#endif",
)
SHA1_C = lines(
    '#include "sha1.h"',
    "#if PROTOCORE_ENABLE_SHA1",
    "int n = B64_LEN + sha1_hash(0);",
    "#endif",
    "int m = B64_LEN;",
)
WS_C = lines(
    "#ifndef WS_H",
    "#if PROTOCORE_ENABLE_TLS",
    "sha1_hash(x);",
    "#elif PROTOCORE_ENABLE_SSH",
    'const char *s = "sha1_hash"; // sha1_zero',
    "char c = 'q';",
    "int d = SHA1_DIGEST;",
    "#elif PROTOCORE_ENABLE_QUIC",
    "sha1_hash(y);",
    "#else",
    "int e = B64_LEN;",
    "#endif",
    "#ifdef PROTOCORE_X",
    "#endif",
    "#endif",
    "#endif",
    "#else",
    "#elif 1",
)
APP_C = lines(
    "#if PROTOCORE_ENABLE_SHA1",
    "int a = sha1_ns;",
    "#endif",
    "#ifndef PROTOCORE_Y",
    "int b = sha1_zero;",
    "#endif",
)


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        put(os.path.join(self.where, "src/sha1/sha1.h"), SHA1_H)
        put(os.path.join(self.where, "src/sha1/sha1.c"), SHA1_C)
        put(os.path.join(self.where, "src/sha1/CMakeLists.txt"), "sha1_hash\n")
        put(os.path.join(self.where, "src/b64/base64.h"), "#define B64_LEN 4\n")
        put(os.path.join(self.where, "src/ws/ws.c"), WS_C)
        put(os.path.join(self.where, "src/app/app.c"), APP_C)
        put(os.path.join(self.where, "src/app/notes.txt"), "sha1_hash\n")
        self.profile = os.path.join(self.where, "esp32_defaults.h")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(gpp, ROOT=self.where, PROFILE=self.profile, FLAGS=(SHA1, BASE64, RNG)),
        )
        self.stack.enter_context(patched(gpp.gen_modules, declared=lambda: DECL))

    def tearDown(self):
        self.stack.close()


class TheTextHelpers(unittest.TestCase):
    def test_code_text(self):
        raw = '"a // b" x \'"\' y // c "d"\n/* e\n f */ z'
        self.assertEqual("\"\" x '' y \n\n z", gpp.code_text(raw))

    def test_is_guard(self):
        self.assertEqual(
            [True, True, True, False, False, False],
            [gpp.is_guard(t) for t in ("X_H", "defined(X_H)", "!defined X_H", "_H", "A", "a && b")],
        )

    def test_gate_expr_and_condition_text(self):
        self.assertEqual("", gpp.gate_expr(None))
        self.assertEqual("", gpp.gate_expr("OPT 2"))
        self.assertEqual("A", gpp.gate_expr("A OPT 2"))
        self.assertEqual("(A && ! B || C)", gpp.gate_expr("A AND NOT B OR C"))
        self.assertEqual("defined(X)", gpp.condition_text("ifdef", " X "))
        self.assertEqual("!defined(X)", gpp.condition_text("ifndef", "X"))
        self.assertEqual("(X > 1)", gpp.condition_text("if", "X > 1"))

    def test_strip_parens(self):
        self.assertEqual("(a) && (b)", gpp.strip_parens(" (a) && (b) "))
        self.assertEqual("a", gpp.strip_parens("((a))"))
        self.assertEqual("(a", gpp.strip_parens("((a)"))
        self.assertEqual("a", gpp.strip_parens("a"))

    def test_split_and_or_and_grouped(self):
        self.assertEqual(["a", "b", "c"], gpp.split_and("(a && b) && c && a && "))
        self.assertEqual(["f(a && b)"], gpp.split_and("f(a && b)"))
        self.assertEqual([], gpp.split_and(""))
        self.assertEqual(["x", "y && z"], gpp.split_or("x || (y && z) ||"))
        self.assertEqual(
            ("(a || b)", "(a && b)", "(a ? b : c)", "a"),
            tuple(map(gpp.grouped, ("a || b", "a && b", "a ? b : c", "a"))),
        )

    def test_reduce(self):
        self.assertEqual(["a"], gpp.reduce([["a"], ["a", "b"], ["a"]]))
        self.assertEqual(["(y && z)", "x"], gpp.reduce([["x || (y && z)"]]))
        self.assertEqual(["1"], gpp.reduce([["a"], []]))
        self.assertEqual(["((a || b) && c)"], gpp.reduce([["a || b", "c"]]))


class TheRender(unittest.TestCase):
    def test_render(self):
        many = [["PROTOCORE_ENABLE_LONG_FEATURE_%d" % k] for k in range(6)]
        with patched(gpp, FLAGS=(SHA1, BASE64, RNG)):
            text = gpp.render({SHA1: [["A", "B"]], BASE64: many, RNG: []})
        rows = text.split("\n")
        self.assertEqual(
            [gpp.BEGIN, "// clang-format off", "#ifndef " + SHA1, "#define %s ((A && B))" % SHA1], rows[:4]
        )
        self.assertEqual(["#ifndef " + RNG, "#define %s 0" % RNG, "#endif", "// clang-format on", gpp.END], rows[-5:])
        self.assertTrue(rows[6].endswith(" \\") and rows[7].startswith("    PROTOCORE_ENABLE_LONG"))
        self.assertTrue(all(len(r) <= 118 for r in rows))
        self.assertEqual(6, text.count("PROTOCORE_ENABLE_LONG"))


class TheTree(InATree):
    def test_primitive_names(self):
        names, dirs = gpp.primitive_names(DECL)
        self.assertEqual({"src/sha1": SHA1, "src/b64": BASE64}, dirs)
        self.assertEqual({"SHA1_DIGEST", "Sha1Context", "sha1_hash", "sha1_zero", "sha1_ns"}, names[SHA1])
        self.assertEqual(({"B64_LEN"}, set()), (names[BASE64], names[RNG]))

    def test_uses(self):
        found = gpp.uses(DECL, *gpp.primitive_names(DECL))
        self.assertEqual([[], ["!defined(PROTOCORE_Y)"]], found[SHA1][:2])
        ws, tls, ssh, quic = ("PROTOCORE_ENABLE_" + n for n in ("WS", "TLS", "SSH", "QUIC"))
        self.assertEqual(
            [[ws, tls], [ws, "!(%s)" % tls, ssh], [ws, "!(%s)" % tls, "!(%s)" % ssh, quic]],
            found[SHA1][2:],
        )
        self.assertEqual([[SHA1], [ws, "!(%s)" % tls, "!(%s)" % ssh, "!(%s)" % quic]], found[BASE64])
        self.assertEqual([], found[RNG])

    def test_main(self):
        put(self.profile, "// no region\n")
        with self.assertRaisesRegex(SystemExit, "holds no primitive_defaults region"):
            gpp.main([])
        put(self.profile, "head\n%s\nold\n%s\ntail\n" % (gpp.BEGIN, gpp.END))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(1, gpp.main(["--check"]))
        self.assertEqual("STALE: esp32_defaults.h primitive defaults are out of date\n", err.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, gpp.main([]))
            self.assertEqual(0, gpp.main(["--check"]))
            self.assertEqual(0, gpp.main([]))
        self.assertEqual(
            [
                "wrote esp32_defaults.h: primitive defaults",
                "esp32_defaults.h: primitive defaults up to date",
                "esp32_defaults.h: unchanged",
            ],
            out.getvalue().splitlines(),
        )
        text = read(self.profile)
        self.assertTrue(text.startswith("head\n") and text.endswith("tail\n"))
        self.assertIn("#define %s (1)" % SHA1, text)
        self.assertIn("#define %s 0" % RNG, text)


class TheRepo(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(gpp.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
