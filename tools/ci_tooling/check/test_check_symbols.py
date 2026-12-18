#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_symbols.

Usage: python tools/ci_tooling/check/test_check_symbols.py

Each test points the check at a source tree and a baseline under build/test_check_symbols/.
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

from tools.ci_tooling.check import check_symbols as cs

WORK = os.path.join(ROOT, "build", "test_check_symbols")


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


def lines(*rows):
    return "\n".join(rows) + "\n"


TREE = {
    "src/good/good.h": lines(
        "#ifndef PROTOCORE_GOOD_H",
        "#define PROTOCORE_GOOD_H",
        "/* #define HIDDEN 1 */",
        "#define PROTOCORE_OK 1",
        "#define PROTOCORE_bad_case 1",
        "#define PROTOCORE_ENABLE_FAR_TOO_LONG_NAME 1",
        "#define LOCAL_X 1",
        "#define PCA9685_ADDR 0x40",
        "#define EMBED_CALL x",
        "typedef enum PROTO_ENUM_PACKED { A, B } ProtocoreThing;",
        "typedef enum { C, D = sizeof(struct { int q; }) } bad_enum;",
        "enum { E };",
        "enum Good { F };",
        "enum lower_tag { G };",
        "EMBED_ENUM_BYTE(GoodByte, H);",
        "EMBED_ENUM_BYTE(bad_byte, I);",
        'const char *s = "enum quoted_tag { J }";',
        "struct PcConn;",
        "int pcconn(void);",
        "int good_call(int x);",
        "#endif",
    ),
    "src/good/protocore.h": lines("#ifndef PROTOCORE_H", "#define PROTOCORE_H", "#endif"),
    "src/good/provisioning_service.h": lines(
        "#ifndef PROTOCORE_PROVISIONING_H", "#define PROTOCORE_PROVISIONING_H", "#endif"
    ),
    "src/good/open.c": "enum { K\n",
    "src/good/notes.txt": "#define NOT_SCANNED 1\n",
    "src/a/dup.h": lines("#ifndef PROTOCORE_DUP_H", "#define PROTOCORE_DUP_H", "#endif"),
    "src/b/dup.h": lines("#pragma once", "#ifndef WRONG_H", "#define WRONG_H", "#endif"),
    "src/b/bare.h": "int x;\n",
    "src/b/ns.cpp": lines("namespace inner {", "}", "namespace {", "}", "using namespace std;"),
    "src/Mixed/File.c": "int y;\n",
    "src/web_assets/skip.h": "#define SKIPPED 1\n",
    "src/.hidden/skip.h": "#define SKIPPED 1\n",
}
EXPECTED = {
    ("macro-case", "src/good/good.h", 5, "macro PROTOCORE_bad_case is not PROTOCORE_UPPER_SNAKE"),
    ("macro-length", "src/good/good.h", 6, "macro PROTOCORE_ENABLE_FAR_TOO_LONG_NAME is 34 chars, over 31"),
    ("macro-prefix", "src/good/good.h", 7, "macro LOCAL_X lacks the PROTOCORE_ prefix"),
    ("enum-name", "src/good/good.h", 11, "enum type bad_enum is not StructName PascalCase"),
    ("enum-name", "src/good/good.h", 14, "enum type lower_tag is not StructName PascalCase"),
    ("enum-name", "src/good/good.h", 16, "enum type bad_byte is not StructName PascalCase"),
    (
        "collision",
        "src/good/good.h",
        1,
        "type and function both normalize to `pcconn` (function declared in src/good/good.h)",
    ),
    ("guard-collision", "src/b/dup.h", 1, "guard PROTOCORE_DUP_H is also produced by src/a/dup.h; rename one header"),
    ("pragma-once", "src/b/dup.h", 1, "#pragma once is not used; write the PROTOCORE_<FILE>_H guard"),
    ("guard-form", "src/b/dup.h", 2, "guard WRONG_H should be PROTOCORE_DUP_H"),
    ("macro-prefix", "src/b/dup.h", 3, "macro WRONG_H lacks the PROTOCORE_ prefix"),
    ("guard-missing", "src/b/bare.h", 1, "no include guard; expected PROTOCORE_BARE_H"),
    ("namespace", "src/b/ns.cpp", 1, "named namespace `inner`; the library is one flat protocore_ scope"),
    ("using-namespace", "src/b/ns.cpp", 5, "using namespace std"),
    ("dir-name", "src/Mixed/File.c", 1, "directory is not snake_case: Mixed"),
    ("file-name", "src/Mixed/File.c", 1, "file name is not snake_case: File.c"),
}


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel, text in TREE.items():
            put(os.path.join(self.where, rel), text)
        self.baseline = os.path.join(self.where, "symbols_baseline.json")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(cs, ROOT=self.where, SRC=os.path.join(self.where, "src"), BASELINE=self.baseline)
        )

    def tearDown(self):
        self.stack.close()


class TheFindings(InATree):
    def test_each_kind(self):
        found = {(f["kind"], f["file"], f["line"], f["msg"]) for f in cs.check()}
        self.assertEqual(set(), EXPECTED - found, "not found")
        self.assertEqual(set(), found - EXPECTED, "not expected")

    def test_guard_for(self):
        self.assertEqual("PROTOCORE_NTRIP_LISTENER_H", cs.guard_for("src/x/ntrip_caster_listener.h"))
        self.assertEqual("PROTOCORE_X_Y_H", cs.guard_for("src/x/x-y.h"))
        with self.assertRaisesRegex(SystemExit, "has no entry in GUARD_EXCEPTIONS"):
            cs.guard_for("src/x/a_name_that_is_far_too_long.h")
        self.assertEqual("x", cs.key({"kind": "x", "file": "f", "msg": "m"})[0])


class TheProgram(InATree):
    def test_the_report(self):
        with argv():
            code, out, _ = said(cs.main)
        self.assertEqual(0, code)
        self.assertIn("check_symbols: 16 violations of docs/SYMBOLS.md\n", out)
        self.assertIn("      3  enum-name\n", out)
        self.assertIn("  src/b/bare.h:1: [guard-missing] no include guard; expected PROTOCORE_BARE_H\n", out)
        with argv("--summary"):
            out = said(cs.main)[1]
        self.assertNotIn("bare.h", out)
        put(os.path.join(self.where, "src/many/many.h"), "".join("#define M_%d 1\n" % i for i in range(50)))
        with argv():
            out = said(cs.main)[1]
        self.assertIn("  ... 7 more (--summary for counts only)\n", out)

    def test_the_baseline(self):
        with argv("--check"):
            self.assertEqual((1, "", "check_symbols: no baseline; run --baseline first\n"), said(cs.main))
        with argv("--baseline"):
            code, out, _ = said(cs.main)
        self.assertEqual(0, code)
        self.assertIn("check_symbols: baseline written, 16 known violations\n", out)
        with argv("--check"):
            self.assertEqual((0, "check_symbols: OK - no new violations (16 known remain)\n", ""), said(cs.main))
        os.remove(os.path.join(self.where, "src/b/bare.h"))
        with argv("--check"):
            out = said(cs.main)[1]
        self.assertEqual("check_symbols: OK - no new violations (15 known remain, 1 fixed since baseline)\n", out)
        put(os.path.join(self.where, "src/b/new.h"), "int z;\n")
        with argv("--check"):
            code, _, err = said(cs.main)
        self.assertEqual(1, code)
        self.assertIn("check_symbols: 1 NEW naming-law violation(s) (see docs/SYMBOLS.md)\n", err)
        self.assertIn("  src/b/new.h:1: [guard-missing] no include guard; expected PROTOCORE_NEW_H\n", err)


class TheTree(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(cs.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
