#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for covmap, covplan, dedupe_sonar_cov and cmake_coverage.

Usage: python tools/ci_tooling/coverage/test_coverage_scripts.py

Each test reads a small matrix and a small report in the build folder of the repository. The test of
cmake_coverage replaces subprocess.run and shutil.which with stand-ins. Thus no cmake, ctest or gcovr runs.
"""

import contextlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.coverage import cmake_coverage, covmap, covplan, dedupe_sonar_cov  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_coverage_scripts")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def captured(call, *args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        value = call(*args)
    return value, out.getvalue(), err.getvalue()


class Patched(object):
    """Sets attributes of a module for the life of a with block, and then puts the old values back."""

    def __init__(self, module, **values):
        self.module = module
        self.values = values
        self.kept = {}

    def __enter__(self):
        for name, value in self.values.items():
            self.kept[name] = getattr(self.module, name)
            setattr(self.module, name, value)
        return self

    def __exit__(self, *ignored):
        for name, value in self.kept.items():
            setattr(self.module, name, value)


def line(number, covered, branches=0, taken=0):
    text = '<lineToCover lineNumber="%d" covered="%s"' % (number, "true" if covered else "false")
    if branches:
        text += ' branchesToCover="%d" coveredBranches="%d"' % (branches, taken)
    return text + "/>"


def report(path, files):
    body = "".join('<file path="%s">%s</file>' % (name, "".join(rows)) for name, rows in files)
    write(path, '<?xml version="1.0"?><coverage version="1">%s</coverage>' % body)


MATRIX = {
    "envs": {
        "native_a": {"src": ["+<src/a/one.c>", "-<a/two.c>", "plain", "+<a/b[1].c>"], "tests": ["test_a"]},
        "native_b": {"src": ["+<d/>"], "tests": ["test_b", "test_a"]},
        "native_c": {"src": ["+<a/one.c>", "+<d/>"], "tests": ["test_c"]},
        "native_pentest": {"src": ["+<a/one.c>"]},
        "native_none": {"src": None},
    }
}


def tree(name):
    """A repository with a matrix, two sources and a report of lines and branches."""
    where = fresh(name)
    write(os.path.join(where, "test", "test_matrix.json"), json.dumps(MATRIX))
    write(os.path.join(where, "src", "a", "one.c"), "int one;\nint two;\nint three;\nint four;\n")
    write(os.path.join(where, "src", "d", "x.c"), "int x;\n")
    report(
        os.path.join(where, "cov.xml"),
        [
            ("src/a/one.c", [line(1, True, 2, 1), line(2, False), line(3, False), line(4, False), line(9, True)]),
            ("src/d/x.c", [line(1, True, 2, 2)]),
            ("src\\a\\one.h", [line(1, False, 4, 0)]),
        ],
    )
    return where


class TheMap(unittest.TestCase):
    def setUp(self):
        self.where = tree("map")
        self.patch = Patched(covmap, ROOT=self.where, MATRIX=os.path.join(self.where, "test", "test_matrix.json"))
        self.patch.__enter__()
        self.envs = covmap.parse_envs()

    def tearDown(self):
        self.patch.__exit__()

    def test_the_matrix(self):
        self.assertEqual(["a/one.c", "a/b[1].c"], self.envs["native_a"]["src"])
        self.assertEqual(["test_a"], self.envs["native_a"]["tests"])
        self.assertEqual({"src": [], "tests": []}, self.envs["native_none"])

    def test_the_owners(self):
        self.assertTrue(covmap.env_covers(self.envs["native_a"], "src/a/one.c"))
        self.assertTrue(covmap.env_covers(self.envs["native_a"], "a/b[1].c"))
        self.assertTrue(covmap.env_covers(self.envs["native_b"], "src/d/x.c"))
        self.assertFalse(covmap.env_covers(self.envs["native_b"], "src/a/one.c"))
        self.assertEqual(["native_a", "native_c", "native_pentest"], covmap.owners(self.envs, "src/a/one.c"))
        self.assertEqual(["native_a", "native_c", "native_pentest"], covmap.owners(self.envs, "src/a/one.h"))
        self.assertEqual(["native_a", "native_c", "native_pentest"], covmap.owners(self.envs, "src/a/one.hpp"))
        self.assertEqual([], covmap.owners(self.envs, "src/q/none.c"))

    def test_the_report(self):
        cov = covmap.load_cov(os.path.join(self.where, "cov.xml"))
        self.assertEqual([(1, 2, 1)], cov["src/a/one.c"])
        self.assertEqual([(1, 4, 0)], cov["src/a/one.h"])
        lines = covmap.load_lines(os.path.join(self.where, "cov.xml"))
        self.assertEqual((2, False), lines["src/a/one.c"][1])
        self.assertEqual([(1, 3), (5, 5)], covmap.runs([1, 2, 3, 5]))
        self.assertEqual("int two;", covmap.src_line("src/a/one.c", 2))
        self.assertEqual("<unavailable>", covmap.src_line("src/a/one.c", 40))
        self.assertEqual("<unavailable>", covmap.src_line("src/a/gone.c", 1))

    def run_main(self, *argv):
        return captured(covmap.main, list(argv))

    def test_the_envs_and_the_sources(self):
        _, out, _ = self.run_main("envs", "src\\a\\one.c", "src/q/none.c")
        self.assertIn("src/a/one.c: native_a native_c native_pentest", out)
        self.assertIn("src/q/none.c: <none>", out)
        _, out, _ = self.run_main("srcs", "native_b", "native_gone")
        self.assertIn("native_b:\n  src/d/\n", out)
        self.assertIn("native_gone: <unknown env>", out)

    def test_the_lines(self):
        cov = os.path.join(self.where, "cov.xml")
        _, out, err = self.run_main("lines", "--cov", cov, "src/a/one.c", "src/d/x.c", "src/gone.c")
        self.assertIn("src/a/one.c  2/5 lines, 3 uncovered", out)
        self.assertIn("src/a/one.c:2-4  (3 lines) | int two;", out)
        self.assertIn("src/gone.c: <not in coverage report>", err)
        self.assertIn("TOTAL 3/6 lines = 50.000%", out)
        _, out, _ = self.run_main("lines", "--cov", cov, "--summary", "--limit", "1")
        self.assertNotIn("int two;", out)
        _, out, _ = self.run_main("lines", "--cov", cov, "--limit", "1")
        self.assertIn("src/a/one.c:2-4", out)
        self.assertNotIn("one.h", out)
        _, out, _ = self.run_main("lines", "--cov", cov, "src/gone.c")
        self.assertIn("TOTAL 0/0 lines = 100.000%", out)

    def test_the_lines_of_one_miss(self):
        cov = os.path.join(self.where, "one.xml")
        report(cov, [("src/d/x.c", [line(1, False)]), ("src/q/z.c", [line(1, False, 2, 0), line(2, True, 2, 2)])])
        _, out, _ = self.run_main("lines", "--cov", cov)
        self.assertIn("src/d/x.c:1  | int x;", out)
        self.assertIn("src/q/z.c  1/2 lines, 1 uncovered  [envs: <no env>]", out)
        _, out, _ = self.run_main("gaps", "--cov", cov)
        self.assertIn("src/q/z.c:1  0/2", out)
        self.assertNotIn("src/q/z.c:2", out)

    def test_the_script(self):
        with Patched(sys, argv=["covmap", "envs", "src/q/none.c"]):
            _, out, _ = captured(runpy.run_path, covmap.__file__, None, "__main__")
        self.assertIn("src/q/none.c: <none>", out)

    def test_the_gaps(self):
        cov = os.path.join(self.where, "cov.xml")
        _, out, err = self.run_main("gaps", "--cov", cov, "src/a/one.c", "src/d/x.c", "src/a/one.h", "src/gone.c")
        self.assertIn("src/a/one.h  0/4 branches, 4 uncovered", out)
        self.assertIn("src/a/one.c:1  1/2  | int one;", out)
        self.assertNotIn("src/d/x.c", out)
        self.assertIn("src/gone.c: <not in coverage report>", err)
        self.assertIn("TOTAL 3/8 branches = 37.500%", out)
        _, out, _ = self.run_main("gaps", "--cov", cov, "--summary", "--limit", "1")
        self.assertIn("src/a/one.h", out)
        self.assertNotIn("src/a/one.c", out)
        _, out, _ = self.run_main("gaps", "--cov", cov, "src/gone.c")
        self.assertIn("TOTAL 0/0 branches = 100.000%", out)


class ThePlan(unittest.TestCase):
    def test_the_units(self):
        where = fresh("plan")
        matrix = {
            "envs": {
                "native_p": {"src": ["+<p/>"], "tests": ["test_p"]},
                "native_q": {"src": ["+<p/>"], "tests": ["test_q"]},
                "native_r": {"src": ["+<r.c>"], "tests": ["test_r"]},
                "native_pentest": {"src": ["+<r.c>"], "tests": ["test_pentest"]},
            }
        }
        write(os.path.join(where, "test", "test_matrix.json"), json.dumps(matrix))
        files = [("src/p/f%d.c" % index, [line(1, True, 2, 1)]) for index in range(7)]
        files += [("src/r.c", [line(1, True, 4, 1)]), ("src/lone.c", [line(1, True, 2, 0)])]
        files += [("src/full.c", [line(1, True, 2, 2)])]
        cov = os.path.join(where, "cov.xml")
        report(cov, files)
        out_json = os.path.join(where, "units.json")
        with Patched(covmap, MATRIX=os.path.join(where, "test", "test_matrix.json")):
            units = covplan.build_units(cov)
            with Patched(sys, argv=["covplan", "--cov", cov, "--json", out_json]):
                value, out, _ = captured(covplan.main)
            with Patched(sys, argv=["covplan", "--cov", cov]):
                captured(covplan.main)
        self.assertEqual(0, value)
        self.assertEqual([7, 3, 2], [unit["missing"] for unit in units])
        self.assertEqual(["native_p", "native_q"], units[0]["envs"])
        self.assertEqual(["test_p", "test_q"], units[0]["suites"])
        self.assertEqual(["native_r"], units[1]["envs"])
        self.assertEqual([], units[2]["envs"])
        self.assertIn("3 independent units, 12 uncovered branches", out)
        self.assertIn("... 1 more", out)
        self.assertIn("!! NO ENV", out)
        with open(out_json, encoding="utf-8") as handle:
            self.assertEqual(units, json.load(handle))
        with Patched(sys, argv=["covplan", "--cov", cov]):
            with self.assertRaises(SystemExit) as stop:
                captured(runpy.run_path, covplan.__file__, None, "__main__")
        self.assertEqual(0, stop.exception.code)


class TheDedupe(unittest.TestCase):
    def test_the_fold(self):
        where = fresh("dedupe")
        cov = os.path.join(where, "cov.xml")
        report(
            cov,
            [("src/a.c", [line(1, False, 2, 0), line(2, False), line(1, True, 4, 1), line(1, False, 2, 2)])],
        )
        value, out, _ = captured(dedupe_sonar_cov.main, [cov])
        self.assertEqual(0, value)
        self.assertIn("folded 2 repeated line record(s)", out)
        rows = covmap.load_cov(cov)["src/a.c"]
        self.assertEqual([(1, 4, 2)], rows)
        self.assertEqual([(1, True), (2, False)], covmap.load_lines(cov)["src/a.c"])
        self.assertEqual(0, dedupe_sonar_cov.dedupe(cov))

    def test_the_usage(self):
        value, _, err = captured(dedupe_sonar_cov.main, [])
        self.assertEqual(2, value)
        self.assertIn("usage:", err)
        with Patched(sys, argv=["dedupe_sonar_cov.py"]):
            with self.assertRaises(SystemExit) as stop:
                captured(runpy.run_path, dedupe_sonar_cov.__file__, None, "__main__")
        self.assertEqual(2, stop.exception.code)


class Result(object):
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Tools(object):
    """A stand-in for subprocess.run. It answers as cmake, ctest and gcovr, and keeps each command."""

    def __init__(self, configure=0, build=0, union=0, broken=()):
        self.configure = configure
        self.build = build
        self.union = union
        self.broken = broken
        self.commands = []

    def __call__(self, cmd, **ignored):
        self.commands.append(cmd)
        if cmd[0] == "cmake":
            return Result(self.configure if "-S" in cmd else self.build)
        if cmd[0] == "ctest" and "-N" in cmd:
            listing = "  Test #1: native_a\n  Test #2: native_pentest\n  Test #3: native_b\nTotal Tests: 3\n"
            return Result(0, listing)
        if cmd[0] == "gcovr" and "--json" in cmd:
            out = cmd[cmd.index("--json") + 1]
            name = os.path.basename(out)[: -len(".json")]
            if name == "native_b":
                return Result(0)
            write(out, "{}")
            return Result(1 if name in self.broken else 0)
        if cmd[0] == "gcovr":
            return Result(self.union, "", "union refused")
        return Result(0)


class TheCmakeCoverage(unittest.TestCase):
    def setUp(self):
        self.where = fresh("cmake")
        self.build = os.path.join(self.where, "build", "cov")
        for env in ("native_a", "native_b", "native_c"):
            os.makedirs(os.path.join(self.build, "CMakeFiles", "%s.dir" % env))
        self.reports = os.path.join(self.where, "reports")
        write(os.path.join(self.reports, "stale.json"), "{}")
        self.out = os.path.join(ROOT, "build", "test_coverage_scripts", "cmake", "coverage.xml")
        self.patch = Patched(cmake_coverage, BUILD=self.build, REPORTS=self.reports, OUT=self.out)
        self.patch.__enter__()

    def tearDown(self):
        self.patch.__exit__()

    def main(self, tools, *argv, which="gcovr"):
        with Patched(subprocess, run=tools), Patched(shutil, which=lambda name: which):
            with Patched(sys, argv=["cmake_coverage", *argv]):
                return captured(cmake_coverage.main)

    def test_a_whole_run(self):
        tools = Tools(build=1)
        value, out, err = self.main(tools, "--cc", "gcc")
        self.assertEqual(0, value)
        self.assertIn("-DCMAKE_C_COMPILER=gcc", tools.commands[0])
        self.assertIn("build reported failures", err)
        self.assertIn("gcovr: 1 env(s) measured, 1 without coverage data", err)
        self.assertIn("no data: native_b", err)
        self.assertIn("wrote ", out)
        self.assertFalse(os.path.exists(os.path.join(self.reports, "stale.json")))
        self.assertNotIn("native_pentest", " ".join(" ".join(cmd) for cmd in tools.commands))

    def test_a_report_of_named_envs(self):
        tools = Tools()
        names = ["native_a"] + ["native_gone%d" % index for index in range(49)]
        value, _, err = self.main(tools, "--report-only", "--envs", *names)
        self.assertEqual(0, value)
        self.assertIn("  50/50", err)
        self.assertEqual("gcovr", tools.commands[0][0])

    def test_a_clean_report(self):
        tools = Tools()
        value, _, err = self.main(tools, "--envs", "native_a", "native_c")
        self.assertEqual(0, value)
        self.assertNotIn("no data", err)
        self.assertNotIn("build reported failures", err)
        self.assertNotIn("-DCMAKE_C_COMPILER=gcc", tools.commands[0])

    def test_the_stops(self):
        tools = Tools()
        with self.assertRaises(SystemExit) as stop:
            self.main(tools, which=None)
        self.assertEqual("gcovr not on PATH", stop.exception.code)
        tools = Tools(configure=1)
        with self.assertRaises(SystemExit) as stop:
            self.main(tools)
        self.assertIn("configure failed", stop.exception.code)
        tools = Tools(broken=("native_a",))
        with self.assertRaises(SystemExit) as stop:
            self.main(tools, "--report-only", "--envs", "native_a")
        self.assertEqual("no tracefiles; nothing to union", stop.exception.code)
        tools = Tools(union=1)
        with self.assertRaises(SystemExit) as stop:
            self.main(tools, "--report-only", "--envs", "native_a")
        self.assertEqual("union failed: union refused", stop.exception.code)

    def test_the_script(self):
        with Patched(shutil, which=lambda name: None), Patched(sys, argv=["cmake_coverage"]):
            with self.assertRaises(SystemExit) as stop:
                captured(runpy.run_path, cmake_coverage.__file__, None, "__main__")
        self.assertEqual("gcovr not on PATH", stop.exception.code)


if __name__ == "__main__":
    unittest.main()
