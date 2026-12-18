#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for affected_common.

Usage: python tools/ci_tooling/lib/test_affected_common.py

The classifier tests give old and new text directly. The read tests use HEAD of this repo.
"""

import contextlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.lib import affected_common as ac


class TheReads(unittest.TestCase):
    def test_git_show_and_file_at(self):
        with contextlib.chdir(ROOT):
            head = ac.git_show("HEAD", "README.md")
            self.assertTrue(head.startswith("<"), head[:40])
            self.assertIsNone(ac.git_show("HEAD", "no/such/file"))
            self.assertEqual(head, ac.file_at("HEAD", "README.md"))
            self.assertIsNone(ac.file_at(None, "no/such/file"))
            with open("README.md", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), ac.file_at(None, "README.md"))


GATE_A = "#ifndef A\n#define A 1\n#endif\n"


class TheConfigHeader(unittest.TestCase):
    def test_each_kind_of_change(self):
        for old, new, want in (
            (None, GATE_A, False),
            (GATE_A, None, False),
            (GATE_A, GATE_A, True),
            (GATE_A, GATE_A + "\n// doc\n/* more */\n * line\n#ifndef B\n#define B 0\n#endif\n#pragma once\n", True),
            ("// old note\n" + GATE_A, "// new note\n" + GATE_A, True),
            (GATE_A, GATE_A.replace("A 1", "A 2"), False),
            (GATE_A, GATE_A + "int x;\n", False),
            (GATE_A, GATE_A + "#include <x.h>\n", False),
            (GATE_A, GATE_A + "#define A 3\n", False),
            (GATE_A, GATE_A + "#define\n", False),
            (GATE_A, GATE_A + "#\n", False),
        ):
            self.assertEqual(want, ac.config_header_additive(old, new), new)


MATRIX = {"defaults": {"x": 1}, "envs": {"native_a": {"tests": ["a"]}, "native_c": {"tests": ["c"]}}}


class TheMatrix(unittest.TestCase):
    def test_each_kind_of_change(self):
        old = json.dumps(MATRIX)
        new = json.loads(old)
        new["envs"]["native_a"]["tests"].append("a2")
        new["envs"]["native_b"] = {"tests": ["b"]}
        del new["envs"]["native_c"]
        self.assertEqual({"native_a", "native_b"}, ac.matrix_changed_envs(old, json.dumps(new)))
        self.assertEqual(set(), ac.matrix_changed_envs(old, old))
        self.assertEqual("FULL", ac.matrix_changed_envs(None, old))
        self.assertEqual("FULL", ac.matrix_changed_envs(old, None))
        self.assertEqual("FULL", ac.matrix_changed_envs(old, "{"))
        self.assertEqual("FULL", ac.matrix_changed_envs(old, json.dumps(dict(MATRIX, defaults={"x": 2}))))
        self.assertEqual(set(), ac.matrix_changed_envs("{}", json.dumps({})))


INI = """; generated, 2 native envs
[platformio]
default_envs = native_a

[env:native_base]
platform = native

[env:native_a]
; tests a
extends = env:native_base

[env:native_c]
extends = env:native_base
"""


class TheIni(unittest.TestCase):
    def test_each_kind_of_change(self):
        added = INI.replace("; generated, 2", "; generated, 3").replace("; tests a", "; the a tests")
        added += "[env:native_b]\nextends = env:native_base\n"
        added = added.replace("[env:native_c]\nextends = env:native_base\n", "")
        self.assertEqual({"native_b"}, ac.ini_changed_envs(INI, added))
        self.assertEqual(set(), ac.ini_changed_envs(INI, INI.replace("; tests a", "")))
        moved = INI.replace("[env:native_a]\n; tests a\nextends", "[env:native_a]\nbuild_flags = -DA\nextends")
        self.assertEqual({"native_a"}, ac.ini_changed_envs(INI, moved))
        self.assertEqual("FULL", ac.ini_changed_envs(None, INI))
        self.assertEqual("FULL", ac.ini_changed_envs(INI, None))
        self.assertEqual("FULL", ac.ini_changed_envs(INI, INI.replace("platform = native", "platform = native2")))
        self.assertEqual("FULL", ac.ini_changed_envs(INI, INI.replace("native_a\n", "native_c\n", 1)))
        self.assertEqual("FULL", ac.ini_changed_envs(INI, INI + "[env:esp32]\nboard = x\n"))


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
