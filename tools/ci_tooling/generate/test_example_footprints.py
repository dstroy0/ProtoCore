#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for example_footprints.

Usage: python tools/ci_tooling/generate/test_example_footprints.py

Each test works in a tree of examples under build/test_example_footprints/. Stand-ins for the
affected_common functions decide whether a change of protocore_config.h is additive.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.generate import example_footprints as ef

WORK = os.path.join(ROOT, "build", "test_example_footprints")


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


def said(call, *args, **kw):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args, **kw)
    return result, out.getvalue()


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def put(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class Terminal(io.StringIO):
    def isatty(self):
        return True


FLAGS = "-DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_MTLS=1 -DPROTOCORE_ENABLE_TLS=1 -DPROTOCORE_ENABLE_=1 -DPROTOCORE_MAX=4"
EXAMPLES = {
    "examples/Foundation/Basic/Basic.ino": '#include "protocore.h"\n',
    "examples/Foundation/Basic/README.md": 'pio ci --project-option="build_flags= %s" Basic.ino\n' % FLAGS,
    "examples/L7/Coap/Coap.ino": '#include "services/iot/coap/coap.h"\n',
    "examples/L7/Coap/managed_components/x/x.ino": "vendor\n",
}
BASIC = {
    "name": "Foundation/Basic",
    "ino": "examples/Foundation/Basic/Basic.ino",
    "flags": FLAGS,
    "feature": "TLS+MTLS+MAX",
    "die": "esp32",
    "board": "esp32dev",
    "fqbn": "esp32:esp32:esp32",
}
COAP = dict(BASIC, name="L7/Coap", ino="examples/L7/Coap/Coap.ino", flags="", feature="core/Coap")


class InATree(unittest.TestCase):
    def setUp(self):
        self.where = fresh(self.id().rsplit(".", 1)[-1])
        for rel, text in EXAMPLES.items():
            put(os.path.join(self.where, rel), text)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(contextlib.chdir(self.where))

    def tearDown(self):
        self.stack.close()


class TheMatrix(InATree):
    def test_all_items(self):
        self.assertEqual([BASIC, COAP], ef.all_items())
        self.assertEqual("", ef.find_flags("absent/README.md"))
        self.assertEqual("core/x", ef.feature_key("-DOTHER=1", "x"))

    def test_find_die_takes_the_board_of_the_readme(self):
        s3 = put("s3/README.md", "pio ci --board=esp32-s3-devkitc1-n8r8 --lib=. x.ino\n")
        bare = put("bare/README.md", "pio ci x.ino --board esp32-s3-devkitc-1\n")
        unknown = put("unknown/README.md", "pio ci --board=esp32-c3-devkitm-1 x.ino\n")
        self.assertEqual(ef.DIES["esp32-s3-devkitc1-n8r8"], ef.find_die(s3))
        self.assertEqual("esp32:esp32:esp32s3:PSRAM=opi,FlashSize=8M", ef.find_die(s3)["fqbn"])
        self.assertEqual(ef.DIES["esp32-s3-devkitc-1"], ef.find_die(bare))
        self.assertEqual(ef.DIE_CLASSIC, ef.find_die("absent/README.md"))
        with self.assertRaises(SystemExit) as stop:
            ef.find_die(unknown)
        self.assertIn("board esp32-c3-devkitm-1 has no entry in DIES", str(stop.exception))

    def test_affected_items_takes_each_kind_of_path(self):
        items = [BASIC, COAP, dict(COAP, name="L7/Gone", ino="examples/L7/Gone/Gone.ino")]
        for changed, want in (
            (["", "docs/x.md", ".github/workflows/other.yml"], []),
            (["examples/Foundation/Basic/README.md"], [BASIC]),
            (["src/services/iot/coap/coap.c"], [COAP]),
            (["src/services/x.h"], items),
            (["src/ports/a.c"], items),
            (["include/x.h"], items),
            (["tools/ci_tooling/generate/example_footprints.py"], items),
            ([".github/workflows/esp32-build.yml"], items),
            (["src/protocore_config.h"], items),
        ):
            self.assertEqual(want, ef.affected_items(items, changed), changed)

    def test_an_additive_config_change_selects_nothing(self):
        seen = []

        def file_at(ref, path):
            seen.append((ref, path))
            return ref

        for additive, want in ((True, []), (False, [BASIC])):
            with patched(ef.ac, file_at=file_at, config_header_additive=lambda old, new: additive):
                self.assertEqual(want, ef.affected_items([BASIC], ["src/protocore_config.h"], base="b", head="h"))
        self.assertEqual([("b", "src/protocore_config.h"), ("h", "src/protocore_config.h")], seen[:2])

    def test_cmd_matrix_reads_stdin(self):
        for stdin, want in (
            (io.StringIO("examples/L7/Coap/Coap.ino\n"), [COAP]),
            (io.StringIO(""), [BASIC, COAP]),
            (Terminal("examples/L7/Coap/Coap.ino\n"), [BASIC, COAP]),
        ):
            with patched(sys, stdin=stdin):
                self.assertEqual(want, json.loads(said(ef.cmd_matrix)[1]))

    def test_opt(self):
        self.assertEqual("b", ef._opt(["matrix", "--base", "b", "--head"], "base"))
        self.assertIsNone(ef._opt(["matrix", "--base", "b", "--head"], "head"))
        self.assertIsNone(ef._opt(["matrix"], "base"))


LOG = (
    "Checking size\nRAM:   [=   ]  9.2% (used 30 bytes from 60 bytes)\nFlash: [==  ] used 1000 bytes from 2000 bytes\n"
)


class TheFootprints(InATree):
    def test_cmd_fragment(self):
        put("build.log", LOG)
        env = {"EX_FEATURE": "TLS", "EX_NAME": "L7/Tls", "EX_FLAGS": "-DX=1", "EX_BOARD": "esp32-s3"}
        with mock.patch.dict(os.environ, env):
            said(ef.cmd_fragment, "build.log", "frag.json")
        self.assertEqual(
            {
                "feature": "TLS",
                "example": "L7/Tls",
                "flags": "-DX=1",
                "board": "esp32-s3",
                "flash_bytes": 1000,
                "flash_capacity": 2000,
                "ram_bytes": 30,
                "ram_capacity": 60,
            },
            json.loads(read("frag.json")),
        )
        put("build.log", "no report\n")
        with mock.patch.dict(os.environ, {}, clear=True):
            said(ef.cmd_fragment, "build.log", "frag.json")
        self.assertEqual(
            ("", "esp32dev", 0), tuple(json.loads(read("frag.json"))[k] for k in ("feature", "board", "ram_bytes"))
        )

    def test_cmd_merge(self):
        put("out.json", json.dumps({"OLD": {"example": "L7/Coap"}, "GONE": {"example": "L7/Gone"}, "NONE": {}}))
        put("frags/a/x.json", json.dumps({"feature": "TLS", "example": "L7/Tls", "flash_bytes": 5, "extra": 1}))
        put("frags/b.json", "not json")
        put("frags/c.json", json.dumps({"example": "L7/X"}))
        _, out = said(ef.cmd_merge, "frags", "out.json")
        self.assertEqual("merged 1 fragments -> out.json: 3 feature entries\n", out)
        self.assertEqual(
            {"NONE": {}, "OLD": {"example": "L7/Coap"}, "TLS": {"example": "L7/Tls", "flash_bytes": 5}},
            json.loads(read("out.json")),
        )
        self.assertEqual(["NONE", "OLD", "TLS"], list(json.loads(read("out.json"))))
        put("out.json", "not json")
        said(ef.cmd_merge, "frags", "out.json")
        self.assertEqual(["TLS"], list(json.loads(read("out.json"))))

    def test_cmd_table(self):
        put(
            "in.json",
            json.dumps(
                {
                    "TLS": {"example": "L7/Tls", "board": "esp32-s3", "flash_bytes": 2048, "flash_capacity": 4096},
                    "A": {"ram_bytes": 32768},
                }
            ),
        )
        _, out = said(ef.cmd_table, "in.json", "out.md")
        self.assertEqual("wrote out.md: 2 rows\n", out)
        rows = read("out.md").splitlines()[-2:]
        self.assertEqual(
            ["| `A` |  | esp32dev | - | 32.0 KB (10.0%) |", "| `TLS` | L7/Tls | esp32-s3 | 2.0 KB (50.0%) | - |"], rows
        )
        said(ef.cmd_table, "absent.json", "out.md")
        self.assertTrue(read("out.md").endswith("| --- | --- | --- | --- | --- |\n"))


class TheProgram(InATree):
    def test_main_takes_each_command(self):
        put("build.log", LOG)
        put("frags/x.json", json.dumps({"feature": "TLS", "example": "L7/Coap"}))
        with patched(sys, stdin=io.StringIO("")), argv("matrix", "--base", "b"):
            self.assertEqual(2, len(json.loads(said(ef.main)[1])))
        for args, made in (
            (("fragment", "build.log", "frag.json"), "frag.json"),
            (("merge", "frags", "out.json"), "out.json"),
            (("table", "out.json", "out.md"), "out.md"),
        ):
            with argv(*args):
                said(ef.main)
            self.assertTrue(os.path.isfile(made))
        with argv("table", "x"), self.assertRaisesRegex(SystemExit, "usage: example_footprints.py matrix"):
            ef.main()

    def test_it_runs_as_main(self):
        with argv("table", "absent.json", "out.md"), contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(ef.__file__, run_name="__main__")
        self.assertTrue(os.path.isfile("out.md"))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
