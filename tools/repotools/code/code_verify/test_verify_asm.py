#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for verify_asm, which reads what the assembler emitted for each case of a manifest.

Usage: python tools/repotools/code/code_verify/test_verify_asm.py

Stand-ins replace shutil.which and subprocess.run. The stand-in finds no tool whose name holds "absent". A compile
with the flag -fail or -fail-quiet fails. A disassembly holds the text of DISASSEMBLY, and the stand-in refuses an
object whose name holds "unreadable". Thus no test runs a compiler. Each manifest sits in build/test_verify_asm/.
"""

import contextlib
import io
import os
import runpy
import shutil
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_at = HERE
while _at != os.path.dirname(_at) and not os.path.isdir(os.path.join(_at, "lib", "repotools")):
    _at = os.path.dirname(_at)
sys.path.insert(0, os.path.join(_at, "lib"))
sys.path.insert(0, HERE)

import verify_asm  # noqa: E402
from repotools import config  # noqa: E402

REPO = os.path.abspath(os.path.join(_at, "..", ".."))
WORK = os.path.join(REPO, "build", "test_verify_asm")
SOURCE = "tools/repotools/code/code_verify/test/lanes.c"
DISASSEMBLY = "vpcmpeqd %ymm0,%ymm1,%ymm2\ncall memcpy\n"


def which(name):
    return None if "absent" in name else "/usr/bin/" + name


def tools(arguments, **options):
    if "-c" in arguments:
        if "-fail" in arguments:
            return types.SimpleNamespace(returncode=1, stderr="lanes.c:1: error: bad\nmore\n", stdout="")
        if "-fail-quiet" in arguments:
            return types.SimpleNamespace(returncode=1, stderr="  ", stdout="")
        return types.SimpleNamespace(returncode=0, stderr="", stdout="")
    if arguments[1].startswith("--disassemble="):
        narrowed = arguments[1] != "--disassemble=old_objdump"
        return types.SimpleNamespace(returncode=0 if narrowed else 1, stdout="narrowed " + DISASSEMBLY, stderr="")
    readable = "unreadable" not in arguments[-1]
    return types.SimpleNamespace(returncode=0 if readable else 1, stdout=DISASSEMBLY, stderr="")


def case(label, **fields):
    lines = ["[[case]]", 'label = "%s"' % label] if label else ["[[case]]"]
    fields.setdefault("compiler", "gcc")
    fields.setdefault("source", SOURCE)
    for key, value in fields.items():
        if isinstance(value, list):
            lines.append("%s = [%s]" % (key, ", ".join('"%s"' % one for one in value)))
        else:
            lines.append('%s = "%s"' % (key, value))
    return "\n".join(lines) + "\n"


def manifest(name, *cases):
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(cases))
    return path


def run(*argv):
    old = (sys.argv, shutil.which, subprocess.run, os.getcwd())
    sys.argv = ["verify_asm.py"] + list(argv)
    shutil.which = which
    subprocess.run = tools
    os.chdir(REPO)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                verify_asm.main()
                code = None
            except SystemExit as stop:
                code = stop.code
    finally:
        sys.argv, shutil.which, subprocess.run, cwd = old
        os.chdir(cwd)
    return code, out.getvalue()


class TheCases(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def test_each_verdict(self):
        path = manifest(
            "all.toml",
            case("passes", require=["vpcmpeqd", "ymm"], forbid=["zmm"], symbol="lanes_matching", grade="builds"),
            case("misses", require=["cmeq"]),
            case("calls out", forbid=["call.*memcpy"], symbol="old_objdump"),
            case("both", require=["cmeq"], forbid=["ymm"]),
            case("agrees", grade="agrees"),
            case("no compiler", compiler="absent-gcc"),
            case("no objdump", objdump="absent-objdump"),
            case("no source", source="tools/none.c"),
            case("loud", flags=["-O2", "-fail"]),
            case("quiet", flags=["-fail-quiet"]),
            case("unreadable"),
            case(None),
        )
        code, said = run(path)
        self.assertEqual(code, 1)
        self.assertIn("passes                   builds vpcmpeqd ymm", said)
        for label in ("misses", "calls out", "both", "no source", "loud", "quiet", "unreadable"):
            self.assertIn("  %-24s FAILED" % label, said)
        self.assertIn("no compiler              SKIPPED, no absent-gcc", said)
        self.assertIn("no objdump               SKIPPED, no absent-objdump", said)
        self.assertIn("did not compile: lanes.c:1: error: bad", said)
        self.assertIn("did not compile: no message", said)
        self.assertIn("'agrees', which this tool cannot issue", said)
        self.assertIn("unlabelled               emits", said)

    def test_show_prints_one_disassembly(self):
        path = manifest("show.toml", case("one", symbol="lanes_matching"), case("two"))
        code, said = run(path, "--show", "one")
        self.assertEqual(code, 0)
        self.assertIn("narrowed vpcmpeqd", said)
        self.assertNotIn("two", said)
        code, said = run(path, "--show")
        self.assertEqual(code, 0)
        self.assertIn("one                      emits", said)

    def test_a_missing_or_empty_manifest_read_nothing(self):
        self.assertEqual(run(os.path.join(WORK, "none.toml"))[0], 2)
        empty = manifest("empty.toml", "title = 'no cases'\n")
        code, said = run(os.path.relpath(empty, REPO))
        self.assertEqual(code, 2)
        self.assertIn("holds no [[case]] entries", said)


class TheManifestPath(unittest.TestCase):
    def test_named_then_configured_then_default(self):
        cfg = config.Config(REPO, {})
        self.assertEqual(verify_asm.manifest_path(cfg, "m.toml"), (os.path.join(REPO, "m.toml"), "named"))
        absolute = os.path.join(WORK, "m.toml")
        self.assertEqual(verify_asm.manifest_path(cfg, absolute), (absolute, "named"))
        configured = config.Config(REPO, {"verify": {"manifest": "x.toml"}})
        self.assertEqual(
            verify_asm.manifest_path(configured, None), (os.path.join(REPO, "x.toml"), "[verify] manifest")
        )
        self.assertEqual(
            verify_asm.manifest_path(cfg, None), (os.path.join(REPO, "verify_asm.toml"), "the default name")
        )

    def test_the_default_manifest_is_absent_here(self):
        code, said = run()
        self.assertEqual(code, 2)
        self.assertIn("which is where the default name pointed", said)

    def test_the_script_runs_as_a_program(self):
        old = (sys.argv, os.getcwd())
        sys.argv = ["verify_asm.py"]
        os.chdir(REPO)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(HERE, "verify_asm.py"), run_name="__main__")
        finally:
            sys.argv = old[0]
            os.chdir(old[1])
        self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
