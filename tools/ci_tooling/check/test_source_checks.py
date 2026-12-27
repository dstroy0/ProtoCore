#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_null_ctx, check_comments, check_examples and check_docs.

Usage: python tools/ci_tooling/check/test_source_checks.py

Each test points a checker at a small tree under build/test_source_checks/. The tracked files do
not change.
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

from tools.ci_tooling.check import check_comments as cc
from tools.ci_tooling.check import check_docs as cd
from tools.ci_tooling.check import check_examples as ce
from tools.ci_tooling.check import check_null_ctx as cn

WORK = os.path.join(ROOT, "build", "test_source_checks")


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


def tree(name, files):
    root = os.path.join(WORK, name)
    shutil.rmtree(root, ignore_errors=True)
    for path, text in files.items():
        full = os.path.join(root, *path.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    return root


class TheNullContextCheck(unittest.TestCase):
    FILES = {
        "src/net/x.c": (
            "int protocore_x(struct XInternal *ctx, int n)\n{\n}\n"
            "static int helper(struct YInternal *ctx);\nint plain(int a);\n"
        ),
        "src/net/notes.txt": "int protocore_y(struct YInternal *ctx);\n",
        "test/t.c": (
            "protocore_x(0, 1);\nprotocore_x(NULL);\nprotocore_x(&state);\nprotocore_x(0x10u, 2);\n"
            "helper(0);\nprotocore_x(ctx);\n"
        ),
    }

    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1], self.FILES)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(cn, _ROOT=self.root, BASELINE=os.path.join(self.root, "floor.json")))

    def tearDown(self):
        self.stack.close()

    def test_findings_take_only_a_literal(self):
        fns, hits = cn.findings(["test", "absent"])
        self.assertEqual({"protocore_x": ("src/net/x.c", "XInternal")}, fns)
        self.assertEqual(["0", "NULL", "0x10u"], [h[3] for h in hits])
        self.assertEqual(("test/t.c", 1), hits[0][:2])

    def test_the_floor(self):
        self.assertEqual(0, cn.load_floor())
        code, out, _ = said(cn.main, ["test"])
        self.assertEqual(1, code)
        self.assertIn("test/t.c:2  protocore_x(NULL)   [src/net/x.c takes struct XInternal *]", out)
        self.assertIn("ABOVE THE FLOOR of 0", out)
        code, out, _ = said(cn.main, ["test", "--baseline"])
        self.assertEqual((0, True), (code, out.endswith("recorded 3 as the floor\n")))
        self.assertEqual(3, cn.load_floor())
        self.assertEqual(0, said(cn.main, ["test"])[0])
        code, out, _ = said(cn.main, [])
        self.assertEqual(0, code)
        self.assertNotIn("below the floor", out)
        with open(cn.BASELINE, "w", encoding="utf-8") as fh:
            json.dump({"count": 9}, fh)
        code, out, _ = said(cn.main, ["test"])
        self.assertEqual(0, code)
        self.assertIn("below the floor of 9", out)


class TheCommentCheck(unittest.TestCase):
    def test_comment_spans_skip_strings(self):
        text = 'a = "http://x // y \\" z";\nb = \'/\';\n/* one\n two */ c; // tail\nd = "line\nnext";\n// end'
        self.assertEqual([(3, "/* one\n two */"), (4, "// tail"), (7, "// end")], cc.comment_spans(text))
        self.assertEqual([(1, "/* open")], cc.comment_spans("/* open"))
        self.assertTrue(cc.is_file_header("/** @file x */", 1))
        self.assertFalse(cc.is_file_header("/** @file x */", 41))

    def test_a_comment_names_a_file_of_the_tree(self):
        root = tree(
            "comment_files",
            {
                "src/a.c": (
                    "/**\n * @file a.c\n * See gone.h.\n */\n"
                    "// See net/b.h, x.py, windows.h and <stdio.h>. old/lost.cpp is not here.\n"
                    "// Tls.h(x) and WsV.host are code.\n"
                ),
                "src/net/b.h": "// a.c\n",
                "tools/x.py": "",
                "tools/node_modules/gone.h": "",
            },
        )
        with patched(cc, SRC=os.path.join(root, "src"), ROOT=root):
            self.assertEqual(
                [("no-such-file", "src/a.c", 3, "gone.h"), ("no-such-file", "src/a.c", 5, "lost.cpp")],
                [(f[0], f[1], f[2], f[4]) for f in cc.findings()],
            )
            code, out, err = said(cc.main, ["--files"])
            self.assertEqual(
                (1, "check_comments: 2 comment(s) name a file that is not in the repository\n"), (code, out)
            )
            self.assertIn("  src/a.c:3: no file has the name gone.h\n", err)
            with open(os.path.join(root, "src", "a.c"), "w", encoding="utf-8") as fh:
                fh.write("// See b.h.\n")
            self.assertEqual(0, said(cc.main, ["--files"])[0])

    def test_findings_and_the_baseline(self):
        lines = "".join("// measured %d\n" % i for i in range(41))
        root = tree(
            "comments",
            {
                "src/a.c": (
                    "/**\n * @file a.c\n * measured header\n */\n"
                    "// It used to be slow.\n// This is cheaper than a copy.\n// For now, beware.\n"
                    "// 120 cycles on the ESP32\n// @brief measured, exempt\n// plain words\n"
                    "/* line one\n   no longer here */\n"
                ),
                "src/many.h": lines,
                "src/notes.md": "// used to be\n",
                "src/.git/x.c": "// formerly\n",
            },
        )
        floor = os.path.join(root, "comments_baseline.json")
        with patched(cc, SRC=os.path.join(root, "src"), ROOT=root), patched(cc.baseline, path_for=lambda *args: floor):
            found = cc.findings()
            kinds = [(f[0], f[1], f[2]) for f in found if f[1] == "src/a.c"]
            self.assertEqual(
                [
                    ("history", "src/a.c", 5),
                    ("tradeoff", "src/a.c", 6),
                    ("meta", "src/a.c", 7),
                    ("measurement", "src/a.c", 8),
                    ("history", "src/a.c", 11),
                ],
                kinds,
            )
            self.assertEqual("history|src/a.c|// It used to be slow.", cc.key_of(found[0]))
            code, _, err = said(cc.main, [])
            self.assertEqual(1, code)
            self.assertIn("check_comments: 46 new story comment(s):", err)
            self.assertIn("  ... 6 more", err)
            self.assertEqual((0, "check_comments: recorded 46 known site(s)\n", ""), said(cc.main, ["--save"]))
            code, out, _ = said(cc.main, [])
            self.assertEqual((0, "check_comments: OK - no new violations (46 known remain, 0 fixed)\n"), (code, out))
            with open(os.path.join(root, "src", "many.h"), "w", encoding="utf-8") as fh:
                fh.write("// measured once\n")
            code, _, err = said(cc.main, [])
            self.assertEqual(1, code)
            self.assertNotIn("more", err)


class TheExampleCheck(unittest.TestCase):
    FILES = {
        "examples/Good/Good.ino": (
            '/** @file\n * ReadState -> RUN\n */\n#include "protocore.h"\n#include "a/b.h"\n'
            'void setup() { Serial.print("WiFi.localIP()"); } // no WiFi.mode(\n'
        ),
        "examples/Good/README.md": (
            "# Good\n\n```cpp\n#include <WiFi.h>\nWiFiClient c;\n```\n\n```text\nWiFi.RSSI()\n```\n\n```\nWiFiUDP u;\n```\n"
        ),
        "examples/Order/Order.ino": '#include "a/b.h"\n#include "protocore.h"\nvoid loop() { WiFi.setSleep(false); }\n',
        "examples/None/None.ino": "#include <Arduino.h>\nvoid loop() {}\n",
        "examples/Bare/Bare.ino": "void loop() {}\n",
        "examples/Bare/helper.h": "esp_wifi_start();\n",
        "examples/Bare/notes.txt": "WiFi.mode(\n",
        "examples/Bare/build/x.ino": "WiFi.mode(\n",
    }

    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1], self.FILES)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(ce, ROOT=self.root, EXAMPLES=os.path.join(self.root, "examples")))

    def tearDown(self):
        self.stack.close()

    def test_the_helpers(self):
        self.assertEqual('x("") ', ce.code_only('x("WiFi.mode(") // WiFi.mode('))
        self.assertEqual("a\n  \n  b", ce.blank_block_comments("a\n/*\n*/b"))

    def test_include_order(self):
        rows = ce.check_sketch_include_order()
        self.assertEqual(
            [
                ("examples/None/None.ino", 1, 'sketch has no #include "protocore.h"', "#include <Arduino.h>"),
                ("examples/Order/Order.ino", 1),
            ],
            [rows[0], rows[1][:2]],
        )
        self.assertEqual(2, len(rows))

    def test_main_names_each_call(self):
        with argv():
            code, _, err = said(ce.main)
        self.assertEqual(1, code)
        for row in (
            "check_examples: 6 problem(s) in 4 file(s)",
            "examples/Bare/helper.h:1: vendor call esp_wifi_* - use the library's physical layer",
            "examples/Good/README.md:4: vendor call #include <WiFi.h>",
            "examples/Good/README.md:5: vendor call WiFiClient",
            "examples/Order/Order.ino:3: vendor call WiFi.setSleep()",
        ):
            self.assertIn(row, err)
        self.assertNotIn("RSSI", err)
        self.assertNotIn("WiFiUDP", err)

    def test_more_than_forty(self):
        many = "".join("WiFi.mode(x);\n" for _ in range(41))
        with open(os.path.join(self.root, "examples", "Bare", "helper.h"), "w", encoding="utf-8") as fh:
            fh.write(many)
        with argv():
            _, _, err = said(ce.main)
        self.assertIn("more (--verbose for all)", err)
        with argv("--verbose"):
            _, _, err = said(ce.main)
        self.assertNotIn("more (--verbose", err)

    def test_a_clean_tree(self):
        clean = tree("examples_clean", {"examples/A/A.ino": '#include "protocore.h"\n'})
        with patched(ce, ROOT=clean, EXAMPLES=os.path.join(clean, "examples")), argv():
            code, out, _ = said(ce.main)
        self.assertEqual((0, "check_examples: OK - example code uses the library API (2 dirs scanned).\n"), (code, out))


class TheDocsCheck(unittest.TestCase):
    MD = (
        "[ok](../src/x.h) [dead](gone.md) [web](https://x) [lambda](int a, int b) [ref](@ref x) [glob](*.md) [frag](#top)\n"
        "`PROTOCORE_OK` `PROTOCORE_GONE` `protocore_ok()` `protocore_gone()` `native_ok` `native_gone`\n"
        "`protocore_strict_a` protocore_strict_b() `protocore_ok` `src/x.h` `src/a/missing.c` `src/main.cpp`\n"
    )
    FILES = {
        "docs/a.md": MD,
        "docs/ROADMAP.md": "`PROTOCORE_GONE` [dead](none.md)\n",
        "docs/many.md": "".join("`PROTOCORE_N%d`\n" % i for i in range(13)),
        "src/x.h": "#define PROTOCORE_OK 1\nint protocore_ok(void);\n",
        "test/test_matrix.json": '{"envs": {"native_ok": {}}}\n',
    }

    def setUp(self):
        self.root = tree(self.id().rsplit(".", 1)[-1], self.FILES)
        mds = ["docs/a.md", "docs/ROADMAP.md", "docs/many.md"]

        def sh(*args):
            return "\n".join(mds) + "\n" if "*.md" in args else "src/x.h\n"

        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patched(cd, ROOT=self.root, sh=sh))
        self.mds = mds

    def tearDown(self):
        self.stack.close()

    def test_each_kind_of_stale_citation(self):
        with argv():
            code, _, err = said(cd.main)
        self.assertEqual(1, code)
        for row in (
            "      [dead link] gone.md",
            "      [unknown flag] PROTOCORE_GONE",
            "      [unknown function] protocore_gone",
            "      [unknown test env] native_gone",
            "      [missing src path] src/a/missing.c",
            "      [dead link] none.md",
            "      ... and 1 more, --all prints them",
            "19 distinct stale citation(s) in 3 file(s), 19 occurrence(s).",
        ):
            self.assertIn(row, err)
        self.assertNotIn("strict", err)
        self.assertNotIn("src/main.cpp", err)
        with argv("--all", "--strict"):
            _, _, err = said(cd.main)
        self.assertIn("      [unknown function (strict)] protocore_strict_a", err)
        self.assertIn("      [unknown function (strict)] protocore_strict_b", err)
        self.assertNotIn("(strict)] protocore_ok", err)
        self.assertNotIn("more, --all", err)

    def test_the_calls_of_a_sample(self):
        self.assertEqual(
            [("protocore_a", 2), ("protocore_b", 1), ("protocore_c", 0), ("protocore_d", None), ("protocore_e", None)],
            cd.calls(
                'protocore_a(f(1, 2), "x, (y"); // protocore_no(1)\n/* protocore_no() */ protocore_b(protocore_c());\n'
                "protocore_d(...); protocore_e(1,"
            ),
        )
        self.assertEqual({"protocore_a": {0, 2}}, cd.declared_counts("int protocore_a(void);\nprotocore_a(b, c)"))

    def test_the_samples(self):
        sample = "```cpp\nprotocore_ok(1);\nprotocore_ok();\nprotocore_old(1);\n```\n"
        copies = "```cpp\n/** @file A.ino */\nint a;\n```\n```c\n/** @file A.ino */\nint b;\n```\n"
        for name, text in (("a.md", sample + copies), ("A.ino", "/** @file A.ino */\nint a;\n")):
            with open(os.path.join(self.root, "docs", name), "w", encoding="utf-8") as fh:
                fh.write(text)
        self.mds[:] = ["docs/a.md"]
        with argv():
            code, _, err = said(cd.main)
        self.assertEqual(1, code)
        for row in (
            "      [copy of a sketch is not the sketch] A.ino",
            "      [unknown function in a sample] protocore_old",
            "      [wrong count of arguments in a sample] protocore_ok",
            "3 distinct stale citation(s) in 1 file(s), 3 occurrence(s).",
        ):
            self.assertIn(row, err)

    def test_a_clean_tree_and_the_helpers(self):
        self.mds[:] = []
        with argv():
            self.assertEqual(
                (0, "check_docs: OK - 0 markdown files, every checked citation resolves.\n", ""), said(cd.main)
            )
        self.assertEqual("", cd.read("absent.md"))


class ThePrograms(unittest.TestCase):
    def test_the_sh_helper_runs_in_the_root(self):
        self.assertIn("tools/ci_tooling/check/check_docs.py", cd.sh("git", "ls-files", "tools/ci_tooling/check/*.py"))

    def run_main(self, module):
        code = None
        with argv(), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                runpy.run_path(module.__file__, run_name="__main__")
            except SystemExit as stopped:
                code = stopped.code
        return code

    def test_each_gated_checker_passes_on_the_tree(self):
        for module in (cn, ce, cd):
            self.assertEqual(0, self.run_main(module), module.__name__)

    def test_the_comment_check_runs_as_main(self):
        self.assertIn(self.run_main(cc), (0, 1))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
