#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for verify, the compare of the toolchains. Stand-ins take the place of the compilers and of llvm-objdump.

Usage: python test/verify/test_verify.py
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import verify  # noqa: E402 - its folder is on the path only now

WORK = os.path.join(HERE, "..", "..", "build", "test_verify")
GOOD = "test/a/a.c:9:test_one:PASS\ntest/a/a.c:12:test_two:PASS\n2 Tests 0 Failures 0 Ignored\nOK\n"
LISTING = "<work>:\n\tmovl\t$1, %eax\n\tjmp\t0x10 <work+0x10>\n\tretq\n"


def done(code=0, out="", err=""):
    return subprocess.CompletedProcess([], code, out, err)


class TheCompare(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        self.said = {"clang": GOOD, "gcc": GOOD, "ir": GOOD, "msvc": GOOD}
        self.codes = {}
        self.listing = {}
        self.broken = ""
        self.link_needs = {}
        self.calls = []

    def tool(self, cmd, env=None, cwd=None, limit=None):
        """The stand-in for each program that a run starts."""
        self.calls.append(cmd)
        line = " ".join(cmd)
        if cmd[0] == "objdump":
            return done(out=self.listing.get("ir" if "clang-ir" in cmd[-1] else "direct", LISTING))
        if cmd[0].endswith("suite.exe"):
            name = "ir" if "clang-ir" in cmd[0] else os.path.basename(os.path.dirname(cmd[0]))
            return done(self.codes.get(name, 0), self.said[name])
        outs = [cmd[at + 1] for at, word in enumerate(cmd) if word == "-o"] + [
            w[3:] for w in cmd if w[:3] in ("/Fo", "/Fe")
        ]
        names = [word[1:] for word in cmd if word.startswith("@")]
        if names:
            with open(names[0], encoding="utf-8") as fh:
                text = fh.read()
            absent = [name for name, needed in self.link_needs.items() if needed not in text]
            if absent:
                return done(1, "x.obj : error LNK2001: unresolved external symbol %s\n" % absent[0])
        elif self.broken and self.broken in line:
            return done(1, "", "a.c:1: error: no such word\n")
        for out in outs:
            open(out, "wb").close()
        return done()

    def run_it(self, chains, last=(), sources=("src/a/a.c", "deps/MMgr/src/m.c", "test/a/a.c")):
        unit = verify.Unit("native_a", "test/a", list(sources), list(last), ["-DA=1"], ["-Isrc", "-Itest/a"], ["b.h"])
        with mock.patch.object(verify, "run_tool", side_effect=self.tool):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                with mock.patch.object(verify, "print", lambda *text: print(*text, file=out), create=True):
                    code = verify.verify(WORK, os.path.join(WORK, "run"), [unit], chains, "objdump", 2, False)
        return code, out.getvalue()

    def chain(self, name, style="gnu", there=True):
        one = verify.Toolchain(name, name, style, [])
        one.present = lambda: there
        return one

    def test_toolchains_that_agree_pass(self):
        code, said = self.run_it([self.chain("clang"), self.chain("gcc"), self.chain("msvc", "msvc", False)])
        self.assertEqual(code, 0, said)
        self.assertIn("absent: msvc", said)
        self.assertIn("ok, as the direct compile", said)
        with open(os.path.join(WORK, "run", "native_a", "functions.tsv"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "source\tfunction\tclang\tgcc\nsrc/a/a.c\twork\t3\t3\n")

    def test_a_case_that_fails_is_named(self):
        self.said["gcc"] = GOOD.replace("test_two:PASS", "test_two:FAIL: Expected 1")
        self.codes["gcc"] = 1
        code, said = self.run_it([self.chain("clang"), self.chain("gcc")])
        self.assertEqual(code, 1)
        self.assertIn("native_a gcc: behavior: test_two", said)
        self.assertIn("do not agree on test_two: clang PASS, gcc FAIL", said)

    def test_a_case_that_one_toolchain_does_not_have_is_named(self):
        self.said["gcc"] = "test/a/a.c:9:test_one:PASS\n"
        code, said = self.run_it([self.chain("clang"), self.chain("gcc")])
        self.assertEqual(code, 1)
        self.assertIn("do not agree on test_two: clang PASS, gcc absent", said)

    def test_a_suite_that_says_nothing_fails(self):
        self.said["gcc"] = ""
        self.assertEqual(self.run_it([self.chain("gcc")])[0], 1)

    def test_an_ir_that_lowers_in_another_way_is_named(self):
        self.listing["ir"] = LISTING.replace("$1", "$2")
        code, said = self.run_it([self.chain("clang")])
        self.assertEqual(code, 1)
        self.assertIn("the IR lowers in another way in work", said)

    def test_a_source_that_does_not_compile_is_named(self):
        self.broken = "src/a/a.c"
        code, said = self.run_it([self.chain("gcc")])
        self.assertEqual(code, 1)
        self.assertIn("does not compile src/a/a.c", said)
        self.assertIn("1 of 3 sources do not compile", said)

    def test_the_last_sources_build_only_where_the_link_needs_them(self):
        self.run_it([self.chain("gcc")], last=["deps/idemIP/src/i.c"])
        self.assertFalse([cmd for cmd in self.calls if "deps/idemIP/src/i.c" in cmd])
        self.link_needs = {"idemip_call": "idemIP"}
        shutil.rmtree(WORK)
        self.assertEqual(self.run_it([self.chain("gcc")], last=["deps/idemIP/src/i.c"])[0], 0)
        self.assertTrue([cmd for cmd in self.calls if "deps/idemIP/src/i.c" in cmd])

    def test_the_names_of_unused_tables_get_a_stand_in(self):
        self.link_needs = {"protocore_unused": "absent.c"}
        code, said = self.run_it([self.chain("msvc", "msvc")])
        self.assertEqual(code, 0, said)
        self.assertIn("1 names of unused tables", said)
        with open(os.path.join(WORK, "run", "native_a", "msvc", "suite.exe.absent.c"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "void protocore_unused(void)\n{\n    __fastfail(7);\n}\n")

    def test_no_toolchain_is_a_failure(self):
        self.assertEqual(self.run_it([self.chain("gcc", "gnu", False)])[0], 1)

    def test_each_style_has_the_flags_of_the_env(self):
        unit = verify.Unit("n", "s", [], [], ["-DA=1"], ["-Isrc"], ["b.h"])
        gnu = verify.Toolchain("gcc", "gcc", "gnu", ["-x"]).command(unit, "a.c", "a.o")
        self.assertLessEqual({"-DA=1", "-Isrc", "-include", "b.h", "-x"}, set(gnu))
        cl = verify.Toolchain("msvc", "cl", "msvc", ["/x"]).command(unit, "a.c", "a.obj")
        self.assertLessEqual({"/DA=1", "/Isrc", "/FIb.h", "/x", "/Foa.obj"}, set(cl))

    def test_a_program_that_does_not_end_is_stopped(self):
        ended = verify.run_tool([sys.executable, "-c", "import time; time.sleep(20)"], limit=1)
        self.assertEqual(ended.returncode, 124)


if __name__ == "__main__":
    unittest.main()
