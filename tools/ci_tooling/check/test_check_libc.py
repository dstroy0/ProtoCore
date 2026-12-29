#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Tests for check_libc.

Usage: python tools/ci_tooling/check/test_check_libc.py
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

from tools.ci_tooling.check import check_libc as cl

WORK = os.path.join(ROOT, "build", "test_check_libc")
HEAD = "Archive member included\n\n/lib/libc.a(libc_a-strlcat.o)\n                              x.o (strlcat)\n\n"
START = "Linker script and memory map\n\n"
OURS = " .text.a        0x400d0020       0x10 /tmp/libProtoCore.a(ssh.c.o)\n"
GONE = " .text.strlcat  0x00000000       0x5a /lib/libc.a(libc_a-strlcat.o)\n"
SHORT = " .text.strdup   0x400d1000       0x15 /lib/libc.a(libc_a-strdup.o)\n"
LONG = " .text._tzset_unlocked_r\n                0x400d2000      0x479 C:\\tools\\lib\\libc.a(libc_a-tzset_r.o)\n"
SHARED = " COMMON         0x3ffb0000        0x4 /lib/libstdc++.a(eh_globals.o)\n"
ROM = "                0x400011f4                        memcpy = 0x400011f4\n"
BOUND = "                0x42001000                        memcpy = protocore_esp_memcpy\n"
CALLS = (
    "\nCross Reference Table\n\nSymbol            File\n"
    "memcpy            /tmp/esp_string.c.o\n                  /lib/libpp.a(wdev.o)\n"
)
DEBUG = " .debug_info    0x00001234      0x100 /lib/libc.a(libc_a-strdup.o)\n"


def said(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = cl.main(argv)
    return status, out.getvalue(), err.getvalue()


class TheMapOfAnImage(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)

    def write(self, name, text):
        path = os.path.join(WORK, name)
        with open(path, "w", encoding="utf-8") as target:
            target.write(text)
        return path

    def test_an_image_with_no_libc_passes(self):
        path = self.write("a.map", HEAD + START + OURS + GONE + DEBUG)
        self.assertEqual(said([path])[0], 0)

    def test_one_byte_of_libc_fails(self):
        status, _, err = said([self.write("a.map", HEAD + START + OURS + SHORT)])
        self.assertEqual(status, 1)
        self.assertIn("has 21 bytes", err)
        self.assertIn("libc(libc_a-strdup.o) .text.strdup", err)

    def test_a_failure_names_who_asked_for_the_member(self):
        head = (
            "Archive member included to satisfy reference by file (symbol)\n\n"
            "/lib/libc.a(libc_a-strdup.o)\n                              /lib/libvfs.a(vfs.c.obj) (strdup)\n"
            "/lib/libvfs.a(vfs.c.obj)      /tmp/main.o (open)\n"
            "/lib/libother.a(libc_a-strdup.o)\n                              /tmp/other.o (other)\n\n"
        )
        status, _, err = said([self.write("a.map", head + START + SHORT)])
        self.assertEqual(status, 1)
        self.assertIn("libc.a(libc_a-strdup.o) comes from: libvfs.a(vfs.c.obj) (strdup) < main.o (open)", err)

    def test_a_long_name_and_a_common_block_count(self):
        status, _, err = said([self.write("a.map", HEAD + START + LONG + SHARED)])
        self.assertEqual(status, 1)
        self.assertIn("has %d bytes" % (0x479 + 4), err)
        self.assertIn("libc(libc_a-tzset_r.o) .text._tzset_unlocked_r", err)
        self.assertIn("libstdc++(eh_globals.o) COMMON", err)

    def test_each_banned_library_counts(self):
        for name in (
            "libc",
            "libc_nano",
            "libm",
            "libstdc++",
            "libsupc++",
            "libwpa_supplicant",
            "libmbedcrypto",
            "libtfpsacrypto",
        ):
            line = " .text.x        0x400d1000       0x15 /lib/%s.a(x.o)\n" % name
            self.assertEqual(said([self.write("a.map", START + line)])[0], 1, name)

    def test_a_library_with_a_similar_name_passes(self):
        line = " .text.x        0x400d1000       0x15 /lib/libcoexist.a(x.o)\n"
        self.assertEqual(said([self.write("a.map", START + line)])[0], 0)

    def test_a_directory_stands_for_each_map(self):
        self.write("a.map", START + OURS)
        self.write("b.map", START + SHORT)
        self.write("c.txt", START + SHORT)
        status, out, err = said([WORK])
        self.assertEqual(status, 1)
        self.assertIn("a.map has no byte", out)
        self.assertNotIn("c.txt", err)

    def test_a_function_of_the_rom_fails(self):
        status, _, err = said([self.write("a.map", HEAD + START + OURS + ROM + CALLS)])
        self.assertEqual(status, 1)
        self.assertIn("takes memcpy from the ROM for esp_string.c.o", err)

    def test_the_last_assignment_of_a_name_counts(self):
        self.assertEqual(said([self.write("a.map", HEAD + START + OURS + ROM + BOUND + CALLS)])[0], 0)
        self.assertEqual(said([self.write("b.map", HEAD + START + OURS + BOUND + ROM + CALLS)])[0], 1)

    def test_a_name_of_the_rom_with_no_caller_in_the_image_passes(self):
        table = "\nCross Reference Table\n\nmemcpy            /lib/libc.a(libc_a-memcpy.o)\n"
        self.assertEqual(said([self.write("a.map", HEAD + START + OURS + ROM + table)])[0], 0)
        self.assertEqual(said([self.write("b.map", HEAD + START + OURS + ROM)])[0], 0)

    def test_no_map_fails(self):
        self.assertEqual(said([])[0], 1)
        self.assertEqual(said([WORK])[0], 1)
        self.assertEqual(said([self.write("a.map", "not a map\n")])[0], 1)

    def test_it_runs_as_a_program(self):
        path = self.write("a.map", START + OURS)
        old = sys.argv
        sys.argv = ["check_libc.py", path]
        try:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as end:
                runpy.run_path(os.path.join(HERE, "check_libc.py"), run_name="__main__")
        finally:
            sys.argv = old
        self.assertEqual(end.exception.code, 0)


BASE = "cc -DA=1 -flto=auto -fno-fat-lto-objects -MD -MT x.o -MF x.o.d -o x.o -c "


class TheObjectsOfAHostBuild(unittest.TestCase):
    """The build, the compiler and nm are replaced by the text that each one writes."""

    def setUp(self):
        shutil.rmtree(WORK, ignore_errors=True)
        os.makedirs(WORK)
        self.words = []
        self.undefined = "                 U protocore_other\n"
        self.listing = BASE + "/r/src/a.c\n" + BASE.replace("-DA=1", "-DA=1 -DB=1") + "/r/src/a.c\n"
        self.fails = False
        self.old = cl.run
        cl.run = self.run_instead

    def tearDown(self):
        cl.run = self.old

    def run_instead(self, words, where):
        if words[0] == "ninja":
            return self.listing
        if words[:2] == ["gcc", "-print-file-name=" + words[1].split("=")[-1]]:
            return "/lib/" + words[1].split("=")[-1] + "\n"
        if words[:2] == ["nm", "-D"]:
            return "0001 T memcpy@@GLIBC_2.14\n0002 W sin\n"
        if words[0] == "nm":
            return self.undefined
        self.words.append(words)
        return None if self.fails else ""

    def test_an_object_with_no_call_passes(self):
        status, out, _ = said(["--objects", WORK])
        self.assertEqual(status, 0)
        self.assertIn("none of the 1 host objects", out)
        self.assertEqual(len(self.words), 1)
        self.assertIn("-DB=1", self.words[0])
        self.assertIn("-fno-stack-protector", self.words[0])
        for word in ("-flto=auto", "-fno-fat-lto-objects", "-MD", "-MF", "-MT", "x.o.d"):
            self.assertNotIn(word, self.words[0])

    def test_a_call_of_the_library_fails(self):
        self.undefined += "                 U memcpy\n                 U sin\n"
        status, _, err = said(["--objects", WORK, "clang"])
        self.assertEqual(status, 1)
        self.assertIn("/r/src/a.c calls memcpy, sin", err)
        self.assertEqual(self.words[0][0], "clang")

    def test_a_source_that_a_test_includes_gets_the_command_of_the_test(self):
        root = WORK.replace(os.sep, "/")
        for name, text in (
            ("test/unit/test_b.c", '#include "b/b.c"\n#include "gone.c"\n#include "b/b.h"\n'),
            ("src/b/b.c", ""),
            ("deps/other/test/test_c.c", '#include "c.c"\n'),
            ("deps/other/src/c.c", ""),
        ):
            os.makedirs(os.path.dirname(os.path.join(WORK, name)), exist_ok=True)
            with open(os.path.join(WORK, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        tests = [root + "/test/unit/test_b.c", root + "/deps/other/test/test_c.c", root + "/test/unit/test_gone.c"]
        found = cl.commands_of("".join(BASE + path + "\n" for path in tests))
        self.assertEqual({root + "/src/b/b.c": BASE + root + "/src/b/b.c"}, found)
        self.listing = BASE + tests[0] + "\n"
        self.undefined += "                 U memcpy\n"
        self.assertIn("/src/b/b.c calls memcpy", said(["--objects", WORK])[2])

    def test_a_source_that_does_not_compile_fails(self):
        self.fails = True
        status, _, err = said(["--objects", WORK])
        self.assertEqual(status, 1)
        self.assertIn("/r/src/a.c does not compile", err)

    def test_a_build_with_no_source_fails(self):
        for path in ("/r/deps/idemIP/src/a.c", "/r/.pio/libdeps/host/Unity/src/unity.c"):
            self.listing = BASE + path + "\n"
            self.assertEqual(said(["--objects", WORK])[0], 1)
        self.listing = None
        self.assertEqual(said(["--objects", WORK])[0], 1)


class TheProgramThatItRuns(unittest.TestCase):
    def test_the_output_and_the_failure(self):
        self.assertEqual(cl.run([sys.executable, "-c", "print(7)"], None).strip(), "7")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(cl.run([sys.executable, "-c", "raise SystemExit('no')"], None))
        self.assertIn("no", err.getvalue())


if __name__ == "__main__":
    unittest.main()
