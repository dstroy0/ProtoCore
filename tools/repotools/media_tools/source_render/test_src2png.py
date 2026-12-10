"""Tests for src2png.py, which renders source files to numbered PNG pages.

Usage: python tools/repotools/media_tools/source_render/test_src2png.py

A stand-in PIL module takes the place of Pillow. Its image writes the size of the page to the file name, and its
font measures each character as 8 pixels. Thus the tests check the pages and their sizes, and need no Pillow.
"""

import contextlib
import io
import os
import runpy
import shutil
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
WORK = os.path.join(ROOT, "build", "test_source_render")
SCRIPT = os.path.join(HERE, "src2png.py")


class Picture(object):
    def __init__(self, mode, size, color=None):
        self.size = size
        self.texts = []

    def save(self, name):
        with open(name, "w", encoding="utf-8") as handle:
            handle.write("%dx%d\n" % self.size)


class Pen(object):
    def __init__(self, picture):
        self.picture = picture

    def textlength(self, text, font=None):
        return 8.0 * len(text)

    def text(self, at, text, font=None, fill=None):
        self.picture.texts.append(text)


class Fonts(object):
    """The fonts that truetype finds. A path that is not in the set raises OSError."""

    found = set()

    @classmethod
    def truetype(cls, path, size):
        if path not in cls.found:
            raise OSError("no font at %s" % path)
        return ("truetype", path, size)

    @staticmethod
    def load_default():
        return ("default",)


PIL = types.ModuleType("PIL")
PIL.Image = types.SimpleNamespace(new=Picture)
PIL.ImageDraw = types.SimpleNamespace(Draw=Pen)
PIL.ImageFont = Fonts
sys.modules["PIL"] = PIL
sys.path.insert(0, HERE)

import src2png  # noqa: E402


def write(relative, text):
    path = os.path.join(WORK, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def run(*argv):
    old = sys.argv
    sys.argv = ["src2png.py"] + [str(value) for value in argv]
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            result = src2png.main()
    finally:
        sys.argv = old
    return result, out.getvalue(), err.getvalue()


class ThePages(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        Fonts.found = set()

    def test_the_font_is_the_first_one_found_or_the_default(self):
        self.assertEqual(src2png.load_font(12), ("default",))
        Fonts.found = {src2png.FONT_CANDIDATES[1]}
        self.assertEqual(src2png.load_font(12), ("truetype", src2png.FONT_CANDIDATES[1], 12))
        self.assertEqual(src2png.char_width(None), 8.0)

    def test_byte_pages_break_only_between_lines(self):
        chunks = list(src2png.by_bytes(["a" * 600, "b" * 600, "c" * 10], 1))
        self.assertEqual([(start, len(chunk)) for start, chunk in chunks], [(0, 1), (1, 2)])
        self.assertEqual(list(src2png.by_bytes([], 1)), [])

    def test_a_file_renders_its_range_by_lines(self):
        source = write("in/one.c", "\n".join("line %d" % number for number in range(1, 11)))
        stem = os.path.join(WORK, "page")
        result, out, _ = run(source, stem, 3, 10, 2, 8)
        self.assertEqual(result, 0)
        self.assertEqual(out.count(".png"), 3)
        with open(stem + "_1.png", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "%dx%d\n" % (int(8.0 * (6 + 7)) + 24, 15 * 3 + 20))

    def test_a_file_with_no_options_takes_the_defaults_and_an_end_past_the_file(self):
        source = write("in/two.c", "a\nb\n")
        self.assertEqual(run(source, os.path.join(WORK, "two"))[0], 0)
        self.assertTrue(os.path.isfile(os.path.join(WORK, "two_1.png")))
        self.assertEqual(run(source, os.path.join(WORK, "far"), 200, 15, 1, 99)[0], 0)
        self.assertEqual(run(source, os.path.join(WORK, "few"), 1)[0], 0)
        self.assertEqual(run(source, os.path.join(WORK, "size"), 1, 9)[0], 0)
        self.assertEqual(run(source, os.path.join(WORK, "start"), 1, 9, 2)[0], 0)
        self.assertTrue(os.path.isfile(os.path.join(WORK, "few_3.png")))

    def test_a_directory_renders_each_source_by_bytes(self):
        write("tree/a.c", "int a;\n")
        write("tree/sub/b.PY", "x = 1\n")
        write("tree/skip.bin", "no\n")
        dest = os.path.join(WORK, "out")
        result, out, _ = run(os.path.join(WORK, "tree"), dest)
        self.assertEqual(result, 0)
        self.assertEqual(sorted(os.listdir(dest)), ["a_c_1.png", "b_py_1.png"])
        self.assertEqual(run(os.path.join(WORK, "tree"), dest, 4)[0], 0)
        self.assertEqual(run(os.path.join(WORK, "tree"), dest, 4, 11)[0], 0)

    def test_too_few_arguments_print_the_usage(self):
        result, _, err = run("only-one")
        self.assertEqual(result, 2)
        self.assertIn("src2png.py", err)

    def test_the_script_runs_as_a_program(self):
        source = write("in/main.c", "x\n")
        old = sys.argv
        sys.argv = ["src2png.py", source, os.path.join(WORK, "main")]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(SCRIPT, run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
