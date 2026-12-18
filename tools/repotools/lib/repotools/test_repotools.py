#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for the shared layer of tools/repotools: boot, root, findings, config and cli.

Usage: python tools/repotools/lib/repotools/test_repotools.py

Each test that needs files makes them in build/test_repotools/. A walk that must find no root looks for a marker
name that no directory holds. Thus no test reads or writes outside the repository.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import unittest

_at = os.path.dirname(os.path.abspath(__file__))
while _at != os.path.dirname(_at) and not os.path.isdir(os.path.join(_at, "lib", "repotools")):
    _at = os.path.dirname(_at)
sys.path.insert(0, os.path.join(_at, "lib"))

from repotools import boot, cli, config, findings, root  # noqa: E402

TOOLKIT = _at
REPO = os.path.abspath(os.path.join(TOOLKIT, "..", ".."))
WORK = os.path.join(REPO, "build", "test_repotools")
ABSENT = "no_directory_holds_this_marker.toml"
# Three double quotes, built here. Thus no fixture text opens a docstring in this file.
QUOTES = chr(34) * 3


def write(relative, text=""):
    path = os.path.join(WORK, relative.replace("/", os.sep))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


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
def environment(**values):
    old = {name: os.environ.get(name) for name in values}
    for name, value in values.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    try:
        yield
    finally:
        for name, value in old.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def said(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


class TheBoot(unittest.TestCase):
    def test_the_root_holds_each_marker_from_any_depth(self):
        self.assertEqual(boot.toolkit_root(), TOOLKIT)
        deep = os.path.join(TOOLKIT, "media_tools", "dataviz", "settings.py")
        self.assertEqual(boot.toolkit_root(deep), TOOLKIT)
        self.assertEqual(boot.toolkit_at("lib"), os.path.join(TOOLKIT, "lib"))

    def test_a_tree_with_no_root_stops_at_the_filesystem_root(self):
        with patched(boot, TOOLKIT_MARKERS=(ABSENT,)):
            with self.assertRaises(SystemExit) as stop:
                boot.toolkit_root(os.path.join(WORK, "x"))
        self.assertIn("no toolkit root above", str(stop.exception))
        with patched(boot, TOOLKIT_MARKERS=(ABSENT,)):
            with self.assertRaises(SystemExit):
                boot.toolkit_root()


class TheRoot(unittest.TestCase):
    def test_the_walk_starts_at_a_file_or_a_directory(self):
        with environment(REPOTOOLS_ROOT=None):
            self.assertEqual(root.find(os.path.join(TOOLKIT, "lib", "repotools", "root.py")), REPO)
            self.assertEqual(root.find(TOOLKIT), REPO)
            old = os.getcwd()
            os.chdir(TOOLKIT)
            try:
                self.assertEqual(root.find(), REPO)
            finally:
                os.chdir(old)

    def test_the_override_wins_or_fails_when_it_holds_no_marker(self):
        with environment(REPOTOOLS_ROOT=REPO):
            self.assertEqual(root.find("anything"), REPO)
        with environment(REPOTOOLS_ROOT=TOOLKIT):
            with self.assertRaises(SystemExit) as stop:
                root.find()
        self.assertIn("holds no repotools.toml", str(stop.exception))

    def test_no_root_gives_none_or_a_refusal(self):
        with environment(REPOTOOLS_ROOT=None), patched(root, CONFIG_NAME=ABSENT):
            self.assertIsNone(root.find(TOOLKIT, required=False))
            with self.assertRaises(SystemExit) as stop:
                root.find(TOOLKIT)
        self.assertIn("copy repo/repo_template/repotools.toml", str(stop.exception))
        with environment(REPOTOOLS_ROOT=None), patched(root, CONFIG_NAME=ABSENT):
            old = os.getcwd()
            os.chdir(TOOLKIT)
            try:
                with self.assertRaises(SystemExit):
                    root.find()
            finally:
                os.chdir(old)

    def test_paths_under_the_root(self):
        self.assertEqual(root.at(REPO, "src"), os.path.join(REPO, "src"))
        self.assertEqual(root.rel(REPO, os.path.join(REPO, "src", "a.c")), "src/a.c")


class TheReport(unittest.TestCase):
    def finish(self, report):
        stream = io.StringIO()
        return report.done(stream), stream.getvalue()

    def test_reading_nothing_is_its_own_outcome(self):
        code, out = self.finish(findings.Report("check"))
        self.assertEqual(code, findings.EXIT_READ_NOTHING)
        self.assertIn("read no files", out)

    def test_a_breaking_finding_refuses_and_a_note_does_not(self):
        report = findings.Report("check")
        report.saw(2)
        report.note("b\\x.md", "3", "a note")
        self.assertEqual(self.finish(report)[0], findings.EXIT_OK)
        report.breaking("a.md", 1, "empty table")
        code, out = self.finish(report)
        self.assertEqual(code, findings.EXIT_BREAKING)
        self.assertIn("  BREAK a.md:1: empty table", out)
        self.assertIn("  note  b/x.md:3: a note", out)
        self.assertIn("check: 2 file(s) checked, 1 breaking, 1 note(s)", out)

    def test_strict_promotes_a_note(self):
        report = findings.Report("check", strict=True)
        report.saw()
        report.note("a.md", 1, "a note")
        self.assertEqual(self.finish(report)[0], findings.EXIT_BREAKING)

    def test_the_stream_defaults_to_stdout(self):
        report = findings.Report("check")
        report.saw()
        code, out = said(report.done)
        self.assertEqual(code, findings.EXIT_OK)
        self.assertIn("1 file(s) checked", out)


class TheMerge(unittest.TestCase):
    def test_a_table_merges_a_named_list_extends_and_a_value_replaces(self):
        base = {"code": {"exclude": ["build", "site"], "extensions": [".c"]}, "layout": {"source": ["src"]}, "n": 1}
        over = {"code": {"exclude": ["site", "deps"], "extensions": [".py"]}, "layout": "flat", "m": 2}
        merged = config._merge(base, over)
        self.assertEqual(merged["code"], {"exclude": ["build", "site", "deps"], "extensions": [".py"]})
        self.assertEqual((merged["layout"], merged["n"], merged["m"]), ("flat", 1, 2))
        self.assertEqual(
            config._merge({"code": {"exclude": "all"}}, {"code": {"exclude": ["x"]}}), {"code": {"exclude": ["x"]}}
        )


def a_config(**data):
    return config.Config(WORK, data)


class TheConfig(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def test_identity(self):
        full = a_config(project={"name": "P", "version": "1.2", "spdx": "MIT", "copyright": "C", "prefix": "PX"})
        self.assertEqual(full.header(), ["P v1.2 - C", "SPDX-License-Identifier: MIT"])
        self.assertEqual(full.prefix(), "PX")
        bare = a_config(project={"name": "P"})
        self.assertEqual(bare.header(), ["P"])
        self.assertEqual((bare.version(), bare.spdx(), bare.copyright_holder(), bare.prefix()), ("", "", "", ""))
        nameless = a_config()
        with self.assertRaises(SystemExit):
            nameless.project_name()

    def test_layout(self):
        cfg = a_config(
            layout={"source": ["src/a"], "docs": ["d"], "examples": ["e"], "tests": ["t"], "fixtures": ["f"]}
        )
        self.assertEqual(cfg.source_roots(), (os.path.join(WORK, "src", "a"),))
        self.assertEqual(
            [len(roots) for roots in (cfg.docs_roots(), cfg.example_roots(), cfg.test_roots(), cfg.fixture_roots())],
            [1, 1, 1, 1],
        )
        self.assertEqual(cfg.scratch_root(), os.path.join(WORK, "build"))
        self.assertEqual(cfg.tools_root(), os.path.join(WORK, "tools"))
        self.assertEqual(cfg.at("x"), os.path.join(WORK, "x"))
        self.assertEqual(cfg.rel(os.path.join(WORK, "x", "y")), "x/y")

    def test_existing_refuses_when_every_root_is_absent(self):
        cfg = a_config()
        self.assertEqual(cfg.existing(()), ())
        absent = os.path.join(WORK, "none")
        with self.assertRaises(SystemExit) as stop:
            cfg.existing((absent,))
        self.assertIn("check nothing", str(stop.exception))

    def test_the_walks_skip_the_excluded_and_another_repository(self):
        write("src/a.c")
        write("src/b.txt")
        write("src/build/skip.c")
        write("src/sub/c.h")
        write("src/other/.git/HEAD")
        write("src/other/d.c")
        write("one.c")
        write("one.txt")
        cfg = a_config(code={"exclude": ["build"], "extensions": [".c", ".h"]}, prose={"extensions": [".md"]})
        roots = (os.path.join(WORK, "src"), os.path.join(WORK, "one.c"), os.path.join(WORK, "one.txt"))
        names = [cfg.rel(path) for path in cfg.walk(roots, cfg.code_extensions())]
        self.assertEqual(names, ["one.c", "src/a.c", "src/other/d.c", "src/sub/c.h"])
        everything = [cfg.rel(path) for path in cfg.walk_all(roots)]
        self.assertEqual(everything, ["one.c", "one.txt", "src/a.c", "src/b.txt", "src/sub/c.h"])
        self.assertIn("src/a.c", [cfg.rel(path) for path in cfg.walk_all()])
        self.assertTrue(cfg.is_excluded(os.path.join(WORK, "src", "build", "skip.c")))
        self.assertEqual(cfg.prose_extensions(), (".md",))

    def test_gates(self):
        cfg = a_config(hooks={"gates": ["prose"], "prose": {"strict": True}})
        self.assertEqual(cfg.gates(), ("prose",))
        self.assertEqual(cfg.gate("prose"), {"strict": True})
        self.assertEqual(cfg.gate("other"), {})

    def test_load_merges_the_defaults_under_the_repository(self):
        cfg = config.load(TOOLKIT)
        self.assertEqual(cfg.where, REPO)
        self.assertEqual(cfg.project_name(), "ProtoCore")
        self.assertIn("node_modules", cfg.excluded_names())
        self.assertIn("layout", config.defaults())
        with environment(REPOTOOLS_ROOT=None), patched(root, CONFIG_NAME=ABSENT):
            self.assertIsNone(config.load(TOOLKIT, required=False))


class TheCommandLine(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)

    def test_the_first_line_of_a_file(self):
        cases = {
            "shebang.py": "#!/usr/bin/env python3\n# Copyright (C) x\n# SPDX-License-Identifier: y\n#\n# Says this.\n",
            "doc.py": QUOTES + "Docstring line.\nmore\n" + QUOTES + "\n",
            "code.py": "import os\n",
            "empty_doc.py": "x = 1\n" + QUOTES,
            "license_only.py": "# Copyright (C) x",
        }
        found = {name: cli._first_line(write("lines/" + name, text)) for name, text in cases.items()}
        self.assertEqual(
            found,
            {
                "shebang.py": "Says this.",
                "doc.py": "Docstring line.",
                "code.py": "",
                "empty_doc.py": "",
                "license_only.py": "",
            },
        )
        self.assertEqual(cli._first_line(os.path.join(WORK, "none.py")), "")

    def tree(self):
        write("kit/lib/repotools/a.py", '"""A tool."""\n')
        write("kit/lib/repotools/a.pyc")
        write("kit/lib/repotools/data.json", "{}")
        write("kit/lib/repotools/__pycache__/a.cpython.pyc")
        write("kit/code/code_verify/sub/b.py", "# B tool.\n")
        return os.path.join(WORK, "kit")

    def test_sets_and_list(self):
        kit = self.tree()
        with patched(cli.boot, toolkit_root=lambda: kit):
            code, out = said(cli.cmd_sets, [])
            self.assertEqual(code, 0)
            self.assertIn("lib/repotools          2 file(s)", out)
            self.assertIn("media_tools            0 file(s)", out)
            code, out = said(cli.cmd_list, [])
        self.assertIn("a.py                       A tool.", out)
        self.assertIn("b.py                       B tool.", out)
        self.assertNotIn("data.json", out)
        self.assertNotIn("media_tools", out)

    def test_config_shows_none_for_an_empty_setting(self):
        bare = config.Config(WORK, {"project": {"name": "P"}, "layout": {"source": ["src"], "docs": ["d"]}})
        with patched(cli.config, load=lambda: bare):
            _, out = said(cli.cmd_config, [])
        self.assertIn("spdx      (none)", out)
        self.assertIn("gates     (none)", out)
        _, out = said(cli.cmd_config, [])
        self.assertIn("project   ProtoCore", out)

    def test_main(self):
        self.assertEqual(said(cli.main, [])[0], 0)
        self.assertIn("repotools sets", said(cli.main, ["help"])[1])
        with self.assertRaises(SystemExit) as stop:
            cli.main(["bogus"])
        self.assertIn("no command named bogus", str(stop.exception))
        self.assertEqual(said(cli.main, ["sets"])[0], 0)

    def test_the_script_runs_as_a_program(self):
        old = sys.argv
        sys.argv = ["cli.py", "sets"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(os.path.join(TOOLKIT, "lib", "repotools", "cli.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
