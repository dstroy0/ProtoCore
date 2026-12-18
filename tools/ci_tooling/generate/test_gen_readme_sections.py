#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_readme_sections.

Usage: python tools/ci_tooling/generate/test_gen_readme_sections.py

Each test points the tool at a config header, a source tree, a footprints file and a README under
build/test_gen_readme_sections/.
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

from tools.ci_tooling.generate import gen_readme_sections as grs
from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_gen_readme_sections")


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


def guard(name, define):
    return "#ifndef %s\n%s\n#endif\n" % (name, define)


CONFIG = "".join(
    (
        "#ifndef PROTOCORE_CONFIG_H\n#define PROTOCORE_CONFIG_H\n",
        "/**\n * @brief Turn on HTTP (PROTOCORE_ENABLE_HTTP). The rest is detail.\n */\n",
        guard("PROTOCORE_ENABLE_HTTP", "#define PROTOCORE_ENABLE_HTTP 1"),
        "// @brief A bare flag with a | pipe\n// over two lines\n",
        guard("PROTOCORE_ENABLE_BARE", "#define PROTOCORE_ENABLE_BARE"),
        guard("PROTOCORE_MAX_X", "#define PROTOCORE_MAX_X 16u"),
        guard("PROTOCORE_HEX", "#define PROTOCORE_HEX 0x1F"),
        guard("PROTOCORE_ALIAS", "#define PROTOCORE_ALIAS PROTOCORE_MAX_X"),
        guard("PROTOCORE_EXPR", "#define PROTOCORE_EXPR (4 * 4)"),
        guard("PROTOCORE_GLUED", "#define PROTOCORE_GLUEDX 1"),
        "#ifndef PROTOCORE_SOLO\n#endif\n",
    )
)
SIZING = "#ifndef PROTOCORE_BUF\n#define PROTOCORE_BUF 512\n#endif\n"

TREE = (
    "src/a.h",
    "src/.hidden",
    "src/__pycache__/x.pyc",
    "src/web/favicons/1.svg",
    "src/web/favicons/2.svg",
    "src/web/favicons/sub/3.svg",
    "src/svc/pair/pair.h",
    "src/svc/pair/pair.c",
    "src/svc/three/a.h",
    "src/svc/three/b.c",
    "src/svc/three/c.txt",
    "src/svc/nested/inner/x.h",
    "src/svc/onlyh/a.h",
    "src/svc/onlyh/b.h",
)
RENDERED_TREE = """src/
├── svc/
│   ├── nested/
│   │   └── inner/
│   │       └── x.h
│   ├── onlyh/
│   │   ├── a.h
│   │   └── b.h
│   ├── pair/  (pair.h, pair.c)
│   └── three/
│       ├── a.h
│       ├── b.c
│       └── c.txt
├── web/
│   └── favicons/  (3 generated files)
└── a.h"""


class TheSections(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel in TREE:
            put(os.path.join(self.where, rel), "x\n")
        config = put(os.path.join(self.where, "config.h"), CONFIG)
        sizing = put(os.path.join(self.where, "sizing.h"), SIZING)
        footprints = put(
            os.path.join(self.where, "footprints.json"),
            json.dumps({"B": {"example": "x/B", "flash_bytes": 2000, "ram_bytes": 10}, "A": {"flash_bytes": 1000}}),
        )
        self.readme = os.path.join(self.where, "README.md")
        tool = dr.tool_id(grs.__file__)
        regions = [dr.Region(self.readme, key, tool) for key in grs.REGIONS]
        put(self.readme, "".join("%s\nold\n%s\n" % (r.begin, r.end) for r in regions))
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patched(
                grs,
                CONFIG_H=config,
                SIZING_H=sizing,
                SRC_DIR=os.path.join(self.where, "src"),
                FOOTPRINTS=footprints,
                README=self.readme,
            )
        )

    def tearDown(self):
        self.stack.close()

    def test_parse_config(self):
        flags, consts = grs.parse_config()
        self.assertEqual(
            [
                ("PROTOCORE_ENABLE_HTTP", "1", "Turn on HTTP."),
                ("PROTOCORE_ENABLE_BARE", "", "A bare flag with a | pipe over two lines"),
            ],
            flags,
        )
        self.assertEqual(
            [
                ("PROTOCORE_MAX_X", "16u", ""),
                ("PROTOCORE_HEX", "0x1F", ""),
                ("PROTOCORE_ALIAS", "PROTOCORE_MAX_X", ""),
                ("PROTOCORE_BUF", "512", ""),
            ],
            consts,
        )

    def test_the_tables(self):
        flags, consts = grs.parse_config()
        self.assertEqual(
            "| Flag | Default | Description |\n| :--- | :-----: | :---------- |\n"
            "| `PROTOCORE_ENABLE_BARE` | `-` | A bare flag with a \\| pipe over two lines |\n"
            "| `PROTOCORE_ENABLE_HTTP` | `1` | Turn on HTTP. |",
            grs.render_flags(flags),
        )
        self.assertIn("| `PROTOCORE_ALIAS` | `PROTOCORE_MAX_X` |  |", grs.render_consts(consts))

    def test_the_tree(self):
        self.assertEqual(RENDERED_TREE, grs.render_tree())

    def test_the_footprint(self):
        rows = grs.render_footprint().splitlines()[-2:]
        self.assertEqual(["| `A` | `-` | 1,000 | 0 |", "| `B` | `x/B` | 2,000 | 10 |"], rows)

    def test_main_writes_and_checks(self):
        for args, code, said in ((("--check",), 1, ""), ((), 0, "  2 flags, 4 constants\n"), (("--check",), 0, "")):
            with argv(*args), contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
                grs.main()
            self.assertEqual(code, stop.exception.code)
            self.assertEqual(said, out.getvalue()[-len(said) :] if said else "")
        text = read(self.readme)
        self.assertIn("```text\n" + RENDERED_TREE + "\n```", text)
        self.assertIn("| `PROTOCORE_BUF` | `512` |  |", text)


class TheProgram(unittest.TestCase):
    def test_it_runs_as_main_on_the_tree(self):
        with argv("--check"), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            runpy.run_path(grs.__file__, run_name="__main__")
        self.assertEqual(0, stop.exception.code)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
