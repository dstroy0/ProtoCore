#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for check_layering.

Usage: python tools/ci_tooling/check/test_check_layering.py

Each test points the check at a tree of src/, include/ and ports/ under build/test_check_layering/.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.check import check_layering as cl

WORK = os.path.join(ROOT, "build", "test_check_layering")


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


TREE = {
    "src/shared/util/util.h": lines(
        "#ifndef PROTOCORE_UTIL_H", "#define PROTOCORE_UTIL_H", '#include "../../crypto/aes/aes.h"', "#endif"
    ),
    "src/shared/util/util.c": '#include "util.h"\n',
    "src/crypto/aes/aes.h": lines(
        "#ifndef PROTOCORE_AES_H",
        "#define PROTOCORE_AES_H",
        "#if PROTOCORE_ENABLE_X // a note",
        '#include "services/web/web.h"',
        "#elif Y",
        "#else",
        '#include "services/web/web.h"',
        "#endif",
        "#include <stdint.h>",
        '#include "ports/board/board.h"',
        '#include "server/clock/clock.h"',
        '#include "no/such/file.h"',
        "#endif",
    ),
    "src/services/web/web.h": lines("#ifndef PROTOCORE_WEB_H", '#include "shared/util/util.h"', "#endif"),
    "src/services/web/web.c": '#include "protocore.h"\n#include "web.h"\n',
    "src/server/clock/clock.h": '#include "services/web/web.h"\n',
    "src/allowed/ok.h": "int ok;\n",
    "src/orphan/dead.h": "int dead;\n",
    "src/orphan/notes.txt": "not a source\n",
    "src/web_assets/skip.h": "int skip;\n",
    "include/protocore.h": '#include "crypto/aes/aes.h"\n#include "server/clock/clock.h"\n',
    "include/notes.txt": "not a source\n",
    "ports/board/board.h": "int board;\n",
    "ports/board/board.c": "int board_c;\n",
    "ports/__pycache__/x.h": "int cache;\n",
}
BROKEN = lines("#ifndef PROTOCORE_BAD_H", "#else", "#endif", "#endif", "#elif Z", "#if A // open")


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel, text in TREE.items():
            put(os.path.join(self.where, rel), text)
        self.baseline = os.path.join(self.where, "layering_baseline.json")
        root = Path(self.where)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(
                cl,
                ROOT=root,
                SRC=root / "src",
                ENTRY=root / "include",
                PORTS=root / "ports",
                BASELINE=self.baseline,
                ORPHAN_ALLOW={"allowed/ok.h": "a reason"},
            )
        )

    def tearDown(self):
        self.stack.close()


class TheParts(InATree):
    def test_layer_of_and_resolve(self):
        self.assertEqual((7, "network_drivers/transport/"), cl.layer_of("network_drivers/transport/tcp/tcp.h"))
        self.assertEqual((-1, ""), cl.layer_of("protocore.h"))
        known = {"a/b.h", "c.h"}
        self.assertEqual("a/b.h", cl.resolve("b.h", "a/x.c", known))
        self.assertEqual("c.h", cl.resolve("c.h", "a/x.c", known))
        self.assertIsNone(cl.resolve("d.h", "a/x.c", known))

    def test_edges_of(self):
        edges, bad = cl.edges_of(Path(self.where, "src/crypto/aes/aes.h"))
        self.assertEqual(
            [
                ("services/web/web.h", 4, "PROTOCORE_ENABLE_X"),
                ("services/web/web.h", 7, "!(Y)"),
                ("ports/board/board.h", 10, ""),
                ("server/clock/clock.h", 11, ""),
                ("no/such/file.h", 12, ""),
            ],
            edges,
        )
        self.assertEqual([], bad)
        broken = put(os.path.join(self.where, "bad.c"), BROKEN)
        self.assertEqual(
            [
                (4, "#endif with no open #if"),
                (5, "#elif with no open #if"),
                (6, "#if never closed: A"),
            ],
            cl.edges_of(Path(broken))[1],
        )
        put(broken, "#ifndef PROTOCORE_BAD_H\n#else\n")
        self.assertEqual([(1, "#if never closed: !(?)")], cl.edges_of(Path(broken))[1])
        put(broken, "#ifndef PROTOCORE_BAD_H\n")
        self.assertEqual([(1, "#if never closed: (include guard)")], cl.edges_of(Path(broken))[1])
        self.assertEqual(([], []), cl.edges_of(Path(self.where, "absent.h")))


class TheProgram(InATree):
    def test_list(self):
        put(os.path.join(self.where, "src/broken/bad.c"), BROKEN)
        code, out = said(cl.main, ["--list"])
        self.assertEqual(0, code)
        self.assertIn("  L3  -> L12  crypto/aes/aes.h:4 -> services/web/web.h  [PROTOCORE_ENABLE_X]\n", out)
        self.assertIn("  L1  -> L3   shared/util/util.h:3 -> crypto/aes/aes.h\n", out)
        self.assertIn("\n3 upward include(s)\n", out)
        self.assertIn("\n1 header(s) nothing includes:\n  orphan/dead.h\n", out)
        self.assertIn("\n3 unbalanced conditional(s):\n  src/broken/bad.c:4: #endif with no open #if\n", out)

    def test_each_failure_in_turn(self):
        bad = put(os.path.join(self.where, "src/broken/bad.c"), BROKEN)
        code, out = said(cl.main, [])
        self.assertEqual(1, code)
        self.assertIn("  src/broken/bad.c:6: #if never closed: A\n", out)
        os.remove(bad)
        code, out = said(cl.main, [])
        self.assertEqual(1, code)
        self.assertIn("Layering guard: header(s) nothing under src/ includes:\n\n  src/orphan/dead.h\n", out)
        os.remove(os.path.join(self.where, "src/orphan/dead.h"))
        code, out = said(cl.main, [])
        self.assertEqual(1, code)
        self.assertIn("  src/crypto/aes/aes.h:7: L3 includes L12  ->  services/web/web.h  [under !(Y)]\n", out)
        self.assertIn("  src/shared/util/util.h:3: L1 includes L3  ->  crypto/aes/aes.h\n", out)
        self.assertIn("\n3 new upward include(s).", out)

    def test_the_baseline(self):
        os.remove(os.path.join(self.where, "src/orphan/dead.h"))
        self.assertEqual(
            (0, "check_layering: recorded 2 known upward include(s) as the floor\n"), said(cl.main, ["--baseline"])
        )
        code, out = said(cl.main, [])
        self.assertEqual(0, code)
        self.assertIn("Layering guard: 1 header(s) allowed to be unincluded:\n  src/allowed/ok.h", out)
        self.assertTrue(
            out.endswith("Layering guard: OK - no new upward includes (2 known upward include(s) remain).\n")
        )
        put(os.path.join(self.where, "src/shared/util/util.h"), lines("#ifndef PROTOCORE_UTIL_H", "#endif"))
        put(
            os.path.join(self.where, "src/services/web/web.c"),
            '#include "protocore.h"\n#include "web.h"\n#include "../../shared/util/util.h"\n',
        )
        out = said(cl.main, [])[1]
        self.assertTrue(out.endswith("(1 known upward include(s) remain, 1 fixed).\n"), out)

    def test_a_clean_tree(self):
        shutil.rmtree(os.path.join(self.where, "src"))
        shutil.rmtree(os.path.join(self.where, "include"))
        put(os.path.join(self.where, "src/shared/a/a.h"), "int a;\n")
        put(os.path.join(self.where, "src/crypto/b/b.c"), '#include "shared/a/a.h"\n')
        with patched(cl, ORPHAN_ALLOW={}):
            self.assertEqual((0, "Layering guard: OK - no new upward includes.\n"), said(cl.main, []))


class TheRepo(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv(), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(cl.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
