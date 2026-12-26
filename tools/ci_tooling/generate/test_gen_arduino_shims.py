#!/usr/bin/env python3
# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for gen_arduino_shims.

Usage: python tools/ci_tooling/generate/test_gen_arduino_shims.py

Each test points the tool at a tree under build/test_gen_arduino_shims/. The tree holds a library.properties, a
cmake/ProtoCoreDeps.cmake and the three dependencies under include/.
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

from tools.ci_tooling.generate import gen_arduino_shims as gas  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_gen_arduino_shims")

DEPS_CMAKE = 'set(PROTOCORE_MMGR_SOURCES\n  "clz/clz.c"\n)\nset(PROTOCORE_IDEMIP_SOURCES\n  "ip/ipv4.c"\n)\nset(PROTOCORE_ARITH_SOURCES\n  "arith/arith.c"\n)\n'


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def body(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@contextlib.contextmanager
def tree(name):
    root = os.path.join(WORK, name)
    shutil.rmtree(root, ignore_errors=True)
    put(os.path.join(root, "library.properties"), "name=ProtoCore\nversion=9.8.7\n")
    put(os.path.join(root, "cmake", "ProtoCoreDeps.cmake"), DEPS_CMAKE)
    put(os.path.join(root, "include", "embedded_types", "include", "embed_types.h"), "")
    put(os.path.join(root, "include", "MMgr", "include", "mmgr.h"), "")
    put(os.path.join(root, "include", "MMgr", "src", "clz", "clz.h"), "")
    put(os.path.join(root, "include", "MMgr", "src", "clz", "clz.c"), "")
    put(os.path.join(root, "include", "idemIP", "src", "ip", "ipv4.h"), "")
    put(os.path.join(root, "include", "idemIP", "src", "ip", "ipv4.c"), "")
    put(os.path.join(root, "src", "protocore.h"), "")
    old = (gas.ROOT, gas.DEPS, gas.DEPS_CMAKE)
    gas.ROOT = root
    gas.DEPS = os.path.join(root, "include")
    gas.DEPS_CMAKE = os.path.join(root, "cmake", "ProtoCoreDeps.cmake")
    try:
        yield root
    finally:
        gas.ROOT, gas.DEPS, gas.DEPS_CMAKE = old


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = gas.main(list(args))
    return code, out.getvalue()


class TheShims(unittest.TestCase):
    def test_each_header_and_each_listed_source_gets_one_shim(self):
        with tree("each") as root:
            self.assertEqual(
                sorted(gas.shims()),
                [
                    "src/clz/clz.h",
                    "src/embed_types.h",
                    "src/mmgr.h",
                    "src/ports/arduino/MMgr/clz/clz.c",
                    "src/ports/arduino/arith/arith/arith.c",
                    "src/ports/arduino/idemIP/ip/ipv4.c",
                    "src/src/ip/ipv4.h",
                ],
            )
            self.assertTrue(os.path.isdir(root))

    def test_a_shim_finds_the_submodule_first_and_the_library_beside_it_second(self):
        with tree("paths"):
            text = gas.shims()["src/src/ip/ipv4.h"]
            self.assertIn('#if __has_include("../../../include/idemIP/src/ip/ipv4.h")', text)
            self.assertIn('#include "../../../../idemIP/src/ip/ipv4.h"', text)
            self.assertIn("ProtoCore v9.8.7", text)
            self.assertIn(gas.MARKER, text)

    def test_write_then_check_is_clean(self):
        with tree("clean") as root:
            code, out = run()
            self.assertEqual(code, 0)
            self.assertIn("wrote 7, removed 0, 7 shims", out)
            self.assertEqual(body(os.path.join(root, "src", "mmgr.h")), gas.shims()["src/mmgr.h"])
            code, out = run("--check")
            self.assertEqual(code, 0)
            self.assertIn("OK - 7 shims", out)

    def test_check_fails_on_a_changed_shim_and_on_an_extra_one(self):
        with tree("stale") as root:
            run()
            put(os.path.join(root, "src", "mmgr.h"), "changed\n")
            put(os.path.join(root, "src", "gone.h"), "// " + gas.MARKER + "\n")
            put(os.path.join(root, "src", "notes.txt"), gas.MARKER)
            code, out = run("--check")
            self.assertEqual(code, 1)
            self.assertIn("missing or different: src/mmgr.h", out)
            self.assertIn("extra: src/gone.h", out)
            self.assertNotIn("notes.txt", out)

    def test_write_replaces_a_changed_shim_and_removes_an_extra_one(self):
        with tree("repair") as root:
            run()
            put(os.path.join(root, "src", "mmgr.h"), "changed\n")
            put(os.path.join(root, "src", "gone.h"), "// " + gas.MARKER + "\n")
            code, out = run()
            self.assertEqual(code, 0)
            self.assertIn("wrote 1, removed 1, 7 shims", out)
            self.assertFalse(os.path.exists(os.path.join(root, "src", "gone.h")))
            self.assertTrue(os.path.exists(os.path.join(root, "src", "protocore.h")))

    def test_the_file_runs_as_a_script(self):
        with tree("script"):
            pass
        old = sys.argv
        # A script has its own folder on the path, and not the root of the repository.
        path = sys.path
        sys.path = [entry for entry in path if entry != ROOT]
        sys.argv = ["gen_arduino_shims.py", "--check"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
                runpy.run_path(os.path.join(HERE, "gen_arduino_shims.py"), run_name="__main__")
        finally:
            sys.argv = old
            sys.path = path
        self.assertEqual(stop.exception.code, 0)
        self.assertIn("gen_arduino_shims: OK - ", out.getvalue())


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
