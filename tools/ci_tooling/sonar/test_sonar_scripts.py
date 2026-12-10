#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the scripts beside the SonarCloud scan, and for the SVG tooltip script.

Usage: python tools/ci_tooling/sonar/test_sonar_scripts.py

Most tests run a script over files in the build folder of the repository. The test of python_coverage replaces
subprocess.run with a stand-in. A real run starts coverage.py inside the coverage.py run of this test. The test of
accept_style_conflicts replaces urlopen with a stand-in, and thus it sends no request.
"""

import contextlib
import io
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import sys
import types
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ci_tooling.assets import svg_tooltips  # noqa: E402
from tools.ci_tooling.sonar import accept_style_conflicts, merge_compiledb, python_coverage, trim_coverage  # noqa: E402

WORK = os.path.join(ROOT, "build", "test_sonar_scripts")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def fresh(name):
    where = os.path.join(WORK, name)
    shutil.rmtree(where, ignore_errors=True)
    os.makedirs(where)
    return where


def printed(call, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        value = call(*args)
    return value, out.getvalue()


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


class TheTrim(unittest.TestCase):
    def test_the_lines_and_the_files_that_go(self):
        tree = pathlib.Path(fresh("trim"))
        write(str(tree / "src" / "a.c"), "one\ntwo\n")
        report = tree / "coverage.xml"
        write(
            str(report),
            '<?xml version="1.0"?><coverage version="1">'
            '<file path="src/a.c"><lineToCover lineNumber="2" covered="true"/>'
            '<lineToCover lineNumber="3" covered="false"/></file>'
            '<file path="src/gone.c"><lineToCover lineNumber="1" covered="true"/></file>'
            "</coverage>",
        )
        with Patched(trim_coverage, ROOT=tree):
            self.assertEqual((1, 1), trim_coverage.trim(report))
            kept = sys.argv
            try:
                sys.argv = ["trim_coverage", str(report)]
                value, text = printed(trim_coverage.main)
                self.assertIn("0 lines past the end of their file, 0 files gone", text)
                sys.argv = ["trim_coverage"]
                value, text = printed(trim_coverage.main)
                self.assertIn("no report at", text)
            finally:
                sys.argv = kept
        raw = report.read_bytes()
        self.assertTrue(raw.startswith(b"<?xml version='1.0' encoding='utf-8'?>\n<coverage"))
        self.assertNotIn(b"gone.c", raw)
        self.assertNotIn(b'lineNumber="3"', raw)


class ThePythonCoverage(unittest.TestCase):
    def test_the_tests_and_the_report(self):
        tree = pathlib.Path(fresh("pycov"))
        for name in ("tools/a/test_one.py", "tools/b/two_test.py", "tools/a/__pycache__/test_old.py", "tools/a/x.py"):
            write(str(tree / name), "\n")
        calls = []

        def run(command, **values):
            calls.append(command)
            failed = command[-1].endswith("two_test.py")
            return types.SimpleNamespace(returncode=1 if failed else 0, stdout="out\n", stderr="err\n")

        with Patched(python_coverage, ROOT=tree, REPORT=tree / "build" / "python_coverage.xml"):
            self.assertEqual(["test_one.py", "two_test.py"], [one.name for one in python_coverage.tool_tests()])
            with Patched(python_coverage.subprocess, run=run):
                value, text = printed(python_coverage.main)
        self.assertEqual(1, value)
        self.assertIn("ok   tools/a/test_one.py", text)
        self.assertIn("FAIL tools/b/two_test.py", text)
        self.assertIn("1 of 2 test(s) failed; report build/python_coverage.xml", text)
        self.assertEqual(["combine"], calls[2][-1:])
        self.assertTrue((tree / "build" / "pycov").is_dir())
        with Patched(python_coverage, ROOT=tree, REPORT=tree / "build" / "python_coverage.xml"):
            with Patched(python_coverage, tool_tests=lambda: []), Patched(python_coverage.subprocess, run=run):
                value, text = printed(python_coverage.main)
        self.assertEqual(0, value)
        # The script as __main__, with the same stand-in. Thus no test of the tree runs.
        with Patched(subprocess, run=run):
            with self.assertRaises(SystemExit) as stop:
                printed(runpy.run_path, python_coverage.__file__, None, "__main__")
        self.assertIn(stop.exception.code, (0, 1))


class TheMergedDatabase(unittest.TestCase):
    def test_a_full_and_an_affected_merge(self):
        tree = fresh("compiledb")
        root = tree.replace("\\", "/")
        frags = os.path.join(tree, "frags")
        write(
            os.path.join(frags, "a.json"),
            json.dumps(
                [
                    {"file": "src/a.c", "directory": root, "command": "cc %s/src/a.c" % root},
                    {"file": "src/b.c", "directory": "."},
                    {"directory": "."},
                ]
            ),
        )
        write(
            os.path.join(frags, "b.json"), json.dumps([{"file": "src/a.c", "directory": "other"}, {"file": "src/c.c"}])
        )
        write(os.path.join(frags, "c.json"), "not json")
        out = os.path.join(tree, "out.json")
        kept = sys.argv
        try:
            sys.argv = ["merge_compiledb", out, os.path.join(frags, "*.json"), "--root", root + "/"]
            value, text = printed(merge_compiledb.main)
            self.assertIn("merged 3 env fragments", text)
            self.assertIn("3 files (3 refreshed, 0 kept from baseline)", text)
            with open(out, encoding="utf-8") as handle:
                merged = json.load(handle)
            self.assertEqual("@ROOT@", merged[0]["directory"])
            self.assertEqual("cc @ROOT@/src/a.c", merged[0]["command"])
            self.assertEqual("@ROOT@", merged[1]["directory"])
            self.assertEqual("@ROOT@", merged[2]["directory"])
            base = os.path.join(tree, "base.json")
            write(
                base,
                json.dumps(
                    [{"file": "src/a.c", "directory": "@ROOT@"}, {"file": "src/old.c"}, {"file": "src/old.c"}, {}]
                ),
            )
            sys.argv = ["merge_compiledb", out, os.path.join(frags, "b.json"), "--baseline", base]
            value, text = printed(merge_compiledb.main)
            self.assertIn("3 files (2 refreshed, 1 kept from baseline)", text)
            here = os.getcwd()
            os.chdir(tree)
            try:
                sys.argv = ["merge_compiledb"]
                value, text = printed(merge_compiledb.main)
                self.assertIn("merged 0 env fragments -> compile_commands.json", text)
            finally:
                os.chdir(here)
        finally:
            sys.argv = kept
        self.assertEqual([], merge_compiledb.load(os.path.join(tree, "none.json")))


class Reply(object):
    """A stand-in for the reply of urlopen: a context manager with read()."""

    def __init__(self, value):
        self.raw = json.dumps(value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *ignored):
        return False

    def read(self, *ignored):
        return self.raw


class TheTriage(unittest.TestCase):
    def test_the_search_and_the_transitions(self):
        asked = []

        def urlopen(request):
            asked.append(request)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
            if request.data is not None:
                return Reply({})
            rule = query["rules"][0]
            page = int(query["p"][0])
            if rule == "cpp:S5816":
                issues = [{"key": "k%d" % at} for at in range(500 if page == 1 else 300)]
                return Reply({"issues": issues, "total": 800})
            return Reply({"issues": [], "total": 0})

        with Patched(accept_style_conflicts.urllib.request, urlopen=urlopen):
            keys = accept_style_conflicts.open_keys_for_rules(["cpp:S5816", "cpp:S125"], "token")
            self.assertEqual(["cpp:S5816"], list(keys))
            self.assertEqual(800, len(keys["cpp:S5816"]))
            self.assertEqual("Bearer token", asked[0].get_header("Authorization"))
            value, text = printed(accept_style_conflicts.transition, keys["cpp:S5816"], "accept", "why", "token", True)
            self.assertEqual(2, text.count("[dry-run] would accept"))
            value, text = printed(accept_style_conflicts.transition, keys["cpp:S5816"], "accept", "why", "token", False)
            self.assertIn("accept: 400 issue(s)", text)
            self.assertEqual(b"issues=", asked[-1].data[:7])
            kept_argv, kept_token = sys.argv, os.environ.get("SONAR_TOKEN")
            try:
                sys.argv = ["accept_style_conflicts", "--dry-run"]
                os.environ["SONAR_TOKEN"] = "token"
                value, text = printed(accept_style_conflicts.main)
                self.assertIn("False positives:", text)
                self.assertIn("cpp:S5816 (strncpy", text)
                self.assertIn("-> 800 issue(s) in this group", text)
                self.assertIn("-> 0 issue(s) in this group", text)
                del os.environ["SONAR_TOKEN"]
                with self.assertRaises(SystemExit) as stop:
                    accept_style_conflicts.main()
                self.assertEqual("SONAR_TOKEN not set", stop.exception.code)
            finally:
                sys.argv = kept_argv
                if kept_token is not None:
                    os.environ["SONAR_TOKEN"] = kept_token


class TheTooltips(unittest.TestCase):
    def test_the_titles(self):
        svg, count = svg_tooltips.add_titles('<a href="x" title="Go">t</a><g class="node" title="Box" id="n">')
        self.assertEqual(2, count)
        self.assertEqual(
            '<a href="x" title="Go"><title>Go</title>t</a><g class="node" title="Box" id="n"><title>Box</title>', svg
        )
        tree = fresh("svg")
        plain = os.path.join(tree, "plain.svg")
        write(plain, '<svg><a title="Tip">x</a></svg>')
        done = os.path.join(tree, "done.svg")
        write(done, "<svg><title>t</title></svg>")
        value, text = printed(svg_tooltips.main, [plain, done])
        self.assertIn("plain.svg: 1 tooltip(s)", text)
        self.assertIn("done.svg: already has <title> children, skipped", text)
        with open(plain, encoding="utf-8") as handle:
            self.assertIn("<title>Tip</title>", handle.read())

    def test_the_programs(self):
        done = subprocess.run(
            [sys.executable, "-m", "tools.ci_tooling.assets.svg_tooltips"], cwd=ROOT, capture_output=True, text=True
        )
        self.assertEqual(1, done.returncode)
        self.assertIn("Turn mermaid", done.stderr)
        tree = fresh("programs")
        page = os.path.join(tree, "a.svg")
        write(page, "<svg></svg>")
        done = subprocess.run(
            [sys.executable, "-m", "tools.ci_tooling.assets.svg_tooltips", page],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, done.returncode, done.stderr)
        done = subprocess.run(
            [
                sys.executable,
                os.path.join(ROOT, "tools", "ci_tooling", "sonar", "trim_coverage.py"),
                os.path.join(tree, "none.xml"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertIn("no report at", done.stdout)
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "tools.ci_tooling.sonar.merge_compiledb",
                os.path.join(tree, "db.json"),
                os.path.join(tree, "*.none"),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertIn("merged 0 env fragments", done.stdout)
        # No token: the script stops before it sends a request.
        quiet = {name: value for name, value in os.environ.items() if name != "SONAR_TOKEN"}
        done = subprocess.run(
            [sys.executable, "-m", "tools.ci_tooling.sonar.accept_style_conflicts"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=quiet,
        )
        self.assertEqual(1, done.returncode)
        self.assertIn("SONAR_TOKEN not set", done.stderr)


def property_value(text, key):
    """Gives the value of one key of a properties file, with its continued lines joined."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith(key + "="):
            continue
        value = line[len(key) + 1 :]
        while value.endswith("\\"):
            index += 1
            value = value[:-1] + lines[index].strip()
        return value
    return None


class TheExclusions(unittest.TestCase):
    def test_the_vendored_paths_under_src_are_the_src_exclusions_past_the_generated_files(self):
        from tools.ci_tooling import vendored

        with open(os.path.join(ROOT, "sonar-project.properties"), encoding="utf-8") as handle:
            text = handle.read()
        generated = {
            "src/network_drivers/application/web_assets.*",
            "src/network_drivers/application/binary_asset_blobs.*",
            "src/web_assets/**",
        }
        listed = [path for path in property_value(text, "sonar.exclusions").split(",") if path.startswith("src/")]
        wanted = [path + "**" for path in vendored.DIRS if path.startswith("src/")]
        wanted += [path for path in vendored.FILES if path.startswith("src/")]
        self.assertEqual(sorted(wanted), sorted(set(listed) - generated))
        self.assertIsNone(property_value(text, "sonar.coverage.exclusions"))

    def test_a_key_that_is_absent_gives_none(self):
        self.assertIsNone(property_value("a=1\n", "b"))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
