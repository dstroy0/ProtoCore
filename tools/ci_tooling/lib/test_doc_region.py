#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for doc_region, which writes the generated regions of tracked documents.
#
#   Usage:  python tools/ci_tooling/lib/test_doc_region.py
#
# Each document is a file under build/test_doc_region/.

import contextlib
import io
import os
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, ROOT)

from tools.ci_tooling.lib import doc_region as dr

WORK = os.path.join(ROOT, "build", "test_doc_region")


def said(call, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        result = call(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


def document(name, text):
    shutil.rmtree(os.path.join(WORK, name), ignore_errors=True)
    os.makedirs(os.path.join(WORK, name))
    path = os.path.join(WORK, name, "doc.md")
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def read(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


class TheHelpers(unittest.TestCase):
    def test_the_root_and_the_tool_id(self):
        self.assertEqual(os.path.normcase(ROOT), os.path.normcase(dr.repo_root("anything")))
        self.assertEqual("tools/ci_tooling/lib/doc_region.py", dr.tool_id(dr.__file__))

    def test_sub_once_replaces_the_first_or_stops(self):
        self.assertEqual("a-b a", dr.sub_once("a a", "a ", "a-b ", "what"))
        with self.assertRaisesRegex(SystemExit, "doc_region: tagline: pattern not found verbatim"):
            dr.sub_once("text", "absent", "x", "tagline")

    def test_re_sub_once_needs_one_match(self):
        self.assertEqual("ships 7 examples", dr.re_sub_once("ships 3 examples", r"\d+", "7", "count"))
        with self.assertRaisesRegex(SystemExit, "pattern 'z' matched 0 times"):
            dr.re_sub_once("text", "z", "y", "count")

    def test_fenced_code_gives_each_block_or_one_language(self):
        md = "intro\n```c\nint a;\n```\n\n  ```py:demo\n  x = 1\n  ```\n```\nplain\n```\n"
        self.assertEqual(
            [("c", "int a;\n", 2), ("py:demo", "  x = 1\n", 6), ("", "plain\n", 9)], list(dr.fenced_code(md))
        )
        self.assertEqual([("py:demo", "  x = 1\n", 6)], list(dr.fenced_code(md, "py")))


class TheRegion(unittest.TestCase):
    def test_the_body_takes_the_fence_or_not(self):
        fenced = dr.Region("doc.md", "KEY", "tool.py")
        self.assertEqual(
            "<!-- BEGIN GENERATED KEY (tool.py) -->\n\n<!-- prettier-ignore-start -->\n\nbody\n\n"
            "<!-- prettier-ignore-end -->\n\n<!-- END GENERATED KEY -->",
            fenced.wrap("\nbody\n"),
        )
        bare = dr.Region("doc.md", "KEY", "tool.py", prettier_ignore=False)
        self.assertEqual(
            "<!-- BEGIN GENERATED KEY (tool.py) -->\n\nbody\n\n<!-- END GENERATED KEY -->", bare.wrap("body")
        )

    def test_a_document_with_no_markers_stops(self):
        region = dr.Region("doc.md", "KEY", "tool.py")
        with self.assertRaisesRegex(SystemExit, "doc.md: missing markers for KEY"):
            region.replace_in("no markers", "body")


class TheApply(unittest.TestCase):
    region = dr.Region("doc.md", "KEY", "tool.py", prettier_ignore=False)

    def start(self, name, newline="\n"):
        text = "top\n%s\nold\n%s\nend 1\n" % (self.region.begin, self.region.end)
        return document(name, text.replace("\n", newline))

    def test_a_write_keeps_crlf_and_runs_the_transform(self):
        path = self.start("crlf", "\r\n")
        bump = lambda text: dr.sub_once(text, "end 1", "end 2", "count")
        code, out, _ = said(dr.apply, path, {self.region: "new"}, transform=bump, label="doc")
        self.assertEqual((0, "wrote doc: KEY\n"), (code, out))
        self.assertEqual(
            "top\r\n%s\r\n\r\nnew\r\n\r\n%s\r\nend 2\r\n" % (self.region.begin, self.region.end), read(path)
        )
        code, out, _ = said(dr.apply, path, {self.region: "new"}, check=True, label="doc")
        self.assertEqual((0, "doc: generated regions up to date\n"), (code, out))

    def test_check_reports_stale_and_then_up_to_date(self):
        path = self.start("check")
        code, _, err = said(dr.apply, path, {self.region: "new"}, check=True)
        self.assertEqual(1, code)
        self.assertIn("STALE: ", err)
        said(dr.apply, path, {self.region: "new"})
        code, out, _ = said(dr.apply, path, {self.region: "new"}, check=True)
        self.assertEqual(0, code)
        self.assertTrue(out.endswith(": generated regions up to date\n"))
        code, out, _ = said(dr.apply, path, {self.region: "new"})
        self.assertEqual(0, code)
        self.assertTrue(out.endswith(": unchanged\n"))

    def test_a_relative_path_starts_at_the_root(self):
        path = self.start("relative")
        relative = os.path.relpath(path, ROOT)
        code, out, _ = said(dr.apply, relative, {self.region: "new"})
        self.assertEqual((0, "wrote %s: KEY\n" % relative), (code, out))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
