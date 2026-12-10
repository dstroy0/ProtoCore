"""Tests for capsweep.py, which compiles each module that gates on a capability with the capability off.

Usage: python tools/dev_env/capsweep_test.py

The test makes a small tree in build/test_capsweep/ and points R of the module at it. A stand-in replaces
subprocess.run. It answers each gcc call from a table, by the file and by the value of the capability. Thus no test
runs a compiler.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import capsweep  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_capsweep")
CAP = "PROTOCORE_HAS_BUS"

# (file, capability value) -> (exit code, stderr, stdout). A pair that is not here compiles.
ANSWERS = {
    ("refuse.c", "0"): (1, "refuse.c:1: error: #error needs a bus\nrefuse.c:9: error: 'x' undeclared\n", ""),
    ("broken.c", "0"): (1, "broken.c:3: error: 'y' undeclared\n", ""),
    ("bare.c", "0"): (1, "", "something failed\n"),
    ("na.c", "1"): (1, "na.c:2: error: 'JsonV' undeclared\n", ""),
    ("na_bare.c", "1"): (1, "fatal: no input\n", ""),
    ("on_error.c", "1"): (1, "on_error.c:1: error: #error wants the off arm\n", ""),
}


def gcc(arguments, **options):
    name = os.path.basename(arguments[-1])
    value = [arg.split("=", 1)[1] for arg in arguments if arg.startswith("-D%s=" % CAP)][-1]
    code, err, out = ANSWERS.get((name, value), (0, "", ""))
    return types.SimpleNamespace(returncode=code, stderr=err, stdout=out)


def write(relative, text):
    path = os.path.join(WORK, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def tree(matrix):
    shutil.rmtree(WORK, ignore_errors=True)
    write(capsweep.CAPS_FILE, "#ifndef %s\n#ifndef PROTOCORE_HAS_NONE\n#ifndef %s\n" % (CAP, CAP))
    write("test/test_matrix.json", json.dumps(matrix))
    for name in ("ok.c", "refuse.c", "broken.c", "bare.c", "na.c", "na_bare.c", "on_error.c"):
        write("src/a/" + name, "#if %s\n#endif\n" % CAP)
    write("src/a/gate.c", "#if PROTOCORE_ENABLE_GATE\n#if %s\n#endif\n#endif\n" % CAP)
    write("src/a/nogate.c", "#if %s\n#endif\n" % CAP)
    write("src/a/other.c", "int other;\n")
    write("src/a/notes.txt", CAP + "\n")


MATRIX = {
    "envs": {
        "e1": {
            "flags": ["-DPROTOCORE_ENABLE_A=1", "-Wall", "-D%s=1" % CAP],
            "src": ["+<a/%s>" % name for name in ("refuse.c", "broken.c", "bare.c", "na.c", "na_bare.c", "on_error.c")]
            + ["-<a/other.c>"],
        },
        "e2": {"flags": ["-DONE=1", "-DTWO=1", "-DTHREE=1", "-DFOUR=1"], "src": ["+<a/ok.c>"]},
        "e3": {"flags": [], "src": ["+<a/ok.c>"]},
        "note": "not an env",
    }
}


@contextlib.contextmanager
def at_work(*argv):
    old = (capsweep.R, subprocess.run, sys.argv)
    capsweep.R = WORK
    subprocess.run = gcc
    sys.argv = ["capsweep.py"] + list(argv)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            yield out
    finally:
        capsweep.R, subprocess.run, sys.argv = old


class TheSweep(unittest.TestCase):
    def setUp(self):
        tree(MATRIX)

    def test_the_capabilities_come_from_the_file_that_demands_them(self):
        with at_work():
            self.assertEqual(capsweep.capabilities(), [CAP, "PROTOCORE_HAS_NONE"])

    def test_each_file_takes_the_env_with_the_most_flags(self):
        with at_work():
            best = capsweep.env_flags()
        self.assertEqual(best["src/a/ok.c"][0], "e2")
        self.assertEqual(best["src/a/na.c"], ("e1", ["PROTOCORE_ENABLE_A=1", "%s=1" % CAP]))
        self.assertNotIn("src/a/other.c", best)

    def test_a_flat_matrix_has_its_envs_at_the_top(self):
        tree(MATRIX["envs"])
        with at_work():
            self.assertEqual(capsweep.env_flags()["src/a/ok.c"][0], "e2")

    def test_a_file_that_no_env_builds_takes_its_own_gate(self):
        with at_work():
            found = {rel: (env, flags) for rel, env, flags in capsweep.gaters(CAP, capsweep.env_flags())}
        self.assertEqual(found["src/a/gate.c"], (None, ["PROTOCORE_ENABLE_GATE=1"]))
        self.assertEqual(found["src/a/nogate.c"], (None, []))
        self.assertNotIn("src/a/other.c", found)

    def test_each_verdict(self):
        with at_work():
            verdicts = {name: capsweep.classify("src/a/" + name, CAP, ["%s=1" % CAP]) for name, _ in ANSWERS}
            verdicts["ok.c"] = capsweep.classify("src/a/ok.c", CAP, [])
        self.assertEqual(verdicts["ok.c"], ("compiles", ""))
        self.assertEqual(verdicts["refuse.c"], ("refuses", ""))
        self.assertEqual(verdicts["broken.c"], ("BROKEN", "'y' undeclared"))
        self.assertEqual(verdicts["bare.c"], ("BROKEN", ""))
        self.assertEqual(verdicts["na.c"][0], "n/a")
        self.assertIn("'JsonV' undeclared", verdicts["na.c"][1])
        self.assertEqual(verdicts["na_bare.c"], ("n/a", "does not build with the capability ON either: "))
        self.assertEqual(verdicts["on_error.c"], ("compiles", ""))

    def test_a_full_run_lists_each_module_and_counts_the_broken(self):
        with at_work() as out:
            result = capsweep.main()
        said = out.getvalue()
        self.assertEqual(result, 1)
        self.assertIn("%s = 0" % CAP, said)
        self.assertNotIn("PROTOCORE_HAS_NONE = 0", said)
        self.assertIn("2 module(s) answer BROKEN", said)
        self.assertIn("2 were compiled on their own gate alone", said)
        self.assertIn("[no env]", said)

    def test_quiet_prints_only_the_broken(self):
        with at_work(CAP, "--quiet") as out:
            capsweep.main()
        lines = [line for line in out.getvalue().splitlines() if line.startswith("  ")]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all("BROKEN" in line for line in lines))

    def test_a_tree_with_no_broken_module_passes(self):
        with at_work("PROTOCORE_HAS_NONE") as out:
            result = capsweep.main()
        self.assertEqual(result, 0)
        self.assertNotIn("own gate alone", out.getvalue())

    def test_the_compile_names_each_include_and_define(self):
        calls = []

        def record(arguments, **options):
            calls.append(arguments)
            return types.SimpleNamespace(returncode=0, stderr="", stdout="ok")

        old = subprocess.run
        subprocess.run = record
        try:
            self.assertEqual(capsweep.compile_with("src/a/ok.c", ["X=1"]), (0, "ok"))
        finally:
            subprocess.run = old
        self.assertEqual(calls[0][0], "gcc")
        self.assertIn("-DX=1", calls[0])

    def test_the_script_runs_as_a_program(self):
        with at_work("PROTOCORE_HAS_NONE"):
            with self.assertRaises(SystemExit) as stop:
                runpy.run_path(os.path.join(HERE, "capsweep.py"), run_name="__main__")
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
