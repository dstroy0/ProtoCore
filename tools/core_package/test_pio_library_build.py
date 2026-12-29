#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for pio_library_build, the PlatformIO extra script of the library.
#
#   Usage:  python tools/core_package/test_pio_library_build.py
#
# A stand-in env takes the place of the PlatformIO env. The libraries are empty files under
# build/test_pio_library_build/.

import contextlib
import io
import os
import runpy
import shutil
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

WORK = os.path.join(ROOT, "build", "test_pio_library_build")
PIO_SCRIPT = os.path.join(HERE, "pio_library_build.py")


def package(*archives):
    """Makes a package under WORK with each archive, as lib/x.a or ld/y.a, and gives its path."""
    shutil.rmtree(WORK, ignore_errors=True)
    for archive in archives:
        path = os.path.join(WORK, "pkg", archive)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").close()
    return os.path.join(WORK, "pkg")


class Env(object):
    """The environment of the library, which records what the script appends."""

    def __init__(self, mcu="esp32"):
        self.mcu = mcu
        self.appended = []

    def BoardConfig(self):
        return {"build.mcu": self.mcu}

    def Append(self, **values):
        self.appended.append(values)


class Shared(object):
    """The shared environment of PlatformIO, with the storage directories and the libraries that it made already."""

    def __init__(self, storages=(), libraries=None):
        self.storages = storages
        self.libraries = libraries
        self.paths = []
        self.middlewares = []
        self.link = []
        self.command = "${TEMPFILE('$LINK -o $TARGET $LINKFLAGS $SOURCES')}"
        self.replaced = {}

    def GetLibSourceDirs(self):
        return self.storages

    def get(self, name):
        return self.libraries if name == "__PIO_LIB_BUILDERS" else None

    def AppendUnique(self, CPPPATH):
        self.paths += [path for path in CPPPATH if path not in self.paths]

    def AddBuildMiddleware(self, callback):
        self.middlewares.append(callback)

    def __getitem__(self, name):
        return {"LINKCOM": self.command}[name]

    def Replace(self, **values):
        self.replaced.update(values)

    def Append(self, LINKFLAGS):
        self.link += LINKFLAGS


def run_extra_script(env, shared=None):
    scons = types.ModuleType("SCons.Script")
    scons.DefaultEnvironment = lambda: shared or Shared()
    modules = {"SCons": types.ModuleType("SCons"), "SCons.Script": scons}
    with mock.patch.dict(sys.modules, modules), contextlib.redirect_stdout(io.StringIO()) as out:
        runpy.run_path(PIO_SCRIPT, init_globals={"Import": lambda name: None, "env": env})
    return out.getvalue()


class TheIncludePathOfIdemip(unittest.TestCase):
    def test_each_library_finds_the_headers(self):
        storage = package("idemIP/src/idemip.h")
        made = types.SimpleNamespace(env=Shared())
        shared = Shared([os.path.join(WORK, "no_such_storage"), storage], [made])
        run_extra_script(Env(), shared)
        want = [os.path.join(os.path.abspath(storage), "idemIP")]
        self.assertEqual((shared.paths, made.env.paths), (want, want))

    def test_a_build_with_no_library_yet_sets_the_shared_path(self):
        storage = package("idemIP/src/idemip.h")
        shared = Shared([storage])
        run_extra_script(Env(), shared)
        self.assertEqual(len(shared.paths), 1)

    def test_a_storage_with_no_idemip_adds_nothing(self):
        made = types.SimpleNamespace(env=Shared())
        shared = Shared([package("MMgr/src/a.h")], [made])
        run_extra_script(Env(), shared)
        self.assertEqual((shared.paths, made.env.paths), ([], []))


class Flags(dict):
    """An environment of SCons for the options of one compile or one link."""

    def Object(self, node, CCFLAGS):
        return (node, CCFLAGS)

    def Replace(self, **values):
        self.update(values)


class Node(object):
    def __init__(self, path):
        self.path = path

    def srcnode(self):
        return self

    def get_abspath(self):
        return self.path


class TheLinkTimeOptimization(unittest.TestCase):
    LTO = ["-flto=auto", "-ffat-lto-objects"]

    def test_protocore_compiles_with_it(self):
        env = Env()
        run_extra_script(env)
        self.assertEqual(env.appended, [{"CCFLAGS": self.LTO}])

    def test_mmgr_and_idemip_compile_with_it_and_another_library_does_not(self):
        storage = package("MMgr/src/a.c")
        made = types.SimpleNamespace(env=Shared())
        shared = Shared([storage], [made])
        run_extra_script(Env(), shared)
        optimize = made.env.middlewares[0]
        self.assertEqual(shared.middlewares, [optimize])
        for name in ("MMgr", "idemIP"):
            node = Node(os.path.join(storage, name, "src", "a.c"))
            self.assertEqual(optimize(Flags(CCFLAGS=["-Os"]), node), (node, ["-Os"] + self.LTO))
        other = Node(os.path.join(storage, "MMgrOther", "a.c"))
        self.assertIs(optimize(Flags(CCFLAGS=["-Os"]), other), other)

    def test_mmgr_builds_with_no_string_shim(self):
        storage = package("MMgr/src/a.c")
        shared = Shared([storage])
        run_extra_script(Env(), shared)
        shim = Node(os.path.join(storage, "MMgr", "src", "config", "mmgr_string_shim.c"))
        self.assertIsNone(shared.middlewares[0](Flags(CCFLAGS=[]), shim))

    def test_the_link_has_no_flag_that_stops_it(self):
        shared = Shared()
        run_extra_script(Env(), shared)
        self.assertEqual(shared.replaced["LINKCOM"][0], shared.command.replace("$LINKFLAGS", "$PROTOCORE_LINKFLAGS"))
        env = Flags(LINKFLAGS=["-Wl,-EL", "-fno-lto", "-u", "main"])
        flags = shared.replaced["PROTOCORE_LINKFLAGS"](None, None, env, False)
        self.assertEqual(flags, ["-Wl,-EL", "-u", "main", "-flto=auto"])


class TheNamesOfTheCLibrary(unittest.TestCase):
    def test_the_link_reads_the_file_of_the_die(self):
        for die in ("esp32", "esp32c6"):
            shared = Shared()
            run_extra_script(Env(die), shared)
            flag, path, wrapped = shared.link
            self.assertEqual(wrapped, "-Wl,--wrap=ieee80211_parse_beacon")
            self.assertEqual(flag, "-T")
            self.assertEqual(path, os.path.join(ROOT, "src", die, "protocore_names.ld"))
            self.assertTrue(os.path.isfile(path))


NAMES = ("memcpy", "memmove", "memcmp", "strcpy", "strncpy", "strcmp", "strncmp", "memset")
SECTIONS = """
Idx Name          Size      VMA       LMA       File off  Algn
  2 .iram0.text   0001a000  408002dc  408002dc  000192dc  2**2
  9 .flash.text   000d1000  42000020  42000020  00040020  2**4
"""
WHOLE = SECTIONS + "\n\n".join(
    "408002dc <%s>:\n408002dc:\tli\tt5,3\n408002e6:\tjalr\t604(ra) # 400008c8 <__ctzsi2>\n40800306:\tret" % name
    for name in NAMES
)
OTHER = "\n\n40800700 <vendor>:\n40800700:\tjal\t42000000 <in_flash>\n"


class TheStringFunctionsInRam(unittest.TestCase):
    """The check of an image. A stand-in for objdump gives the listing."""

    def check(self, listing, die="esp32c6", code=0):
        shared = Shared()
        run_extra_script(Env(die), shared)
        action = shared.replaced["LINKCOM"][1]
        env = Flags(ENV={"PATH": "bin"})
        env.subst = lambda name: {"$CC": "riscv32-esp-elf-gcc"}[name]
        env.BoardConfig = lambda: {"build.mcu": die}
        # As objdump does: a run with -j shows no other section
        rest = listing.replace(SECTIONS, SECTIONS.replace(" .flash.text", " .gone"))
        head = SECTIONS if SECTIONS in listing else ""

        def objdump(command, **_):
            text = rest if "-j" in command else head
            return types.SimpleNamespace(returncode=code, stdout=text.encode() + b"\x90")

        with mock.patch("subprocess.run", side_effect=objdump) as run:
            with contextlib.redirect_stderr(io.StringIO()) as said:
                status = action(["firmware.elf"], None, env)
        return status, said.getvalue(), [call[0][0][0] for call in run.call_args_list]

    def test_an_image_with_whole_functions_passes(self):
        self.assertEqual(self.check(WHOLE + OTHER), (0, "", ["riscv32-esp-elf-objdump"] * 2))

    def test_a_call_to_another_function_stops_the_build(self):
        call = "408002fa:\tjalr\t-612(ra) # 42007092 <mmgr_memor_cpy>\n40800306:\tret"
        status, said, _ = self.check(WHOLE.replace("40800306:\tret", call, 1) + OTHER)
        self.assertEqual(status, 1)
        self.assertIn("memcpy: 408002fa: jalr -612(ra) # 42007092 <mmgr_memor_cpy>", said)

    def test_a_function_that_is_not_in_ram_stops_the_build(self):
        status, said, _ = self.check(SECTIONS + OTHER)
        self.assertEqual((status, said.count("not in RAM")), (1, 8))

    def test_an_image_that_shows_no_flash_stops_the_build(self):
        status, said, _ = self.check(WHOLE.replace(SECTIONS, ""))
        self.assertEqual(status, 1)
        self.assertIn("the image shows no section in the flash", said)

    def test_a_tool_that_fails_stops_the_build(self):
        status, said, _ = self.check(WHOLE, code=1)
        self.assertEqual((status, said), (1, "ProtoCore: riscv32-esp-elf-objdump does not read the image\n"))

    def test_the_name_of_this_library_counts_too(self):
        listing = WHOLE.replace("<mem", "<protocore_esp_mem").replace("<strcpy>", "<protocore_esp_strcpy>")
        self.assertEqual(self.check(listing + OTHER)[0], 0)
        self.assertEqual(self.check(listing.replace("<protocore_esp_memset>", "<vendor_set>"))[0], 1)

    def test_a_part_of_memcpy_in_the_flash_stops_the_build(self):
        part = "\n\n40800800 <string_words_copy.isra.0>:\n40800800:\tjal\t42000100 <in_flash>\n"
        status, said, _ = self.check(WHOLE + part)
        self.assertEqual(status, 1)
        self.assertIn("string_words_copy: 40800800: jal 42000100 <in_flash>", said)

    def test_an_address_from_a_word_in_ram_stops_the_build(self):
        words = "\nContents of section .iram0.text:\n 40800a00 00000000 00100042 01000000 00000000  .......B........\n"
        load = "408002fa:\tl32r\ta8, 40800a04 <vectors+0x4>\n408002fd:\tcallx8\ta8\n40800306:\tret"
        listing = words + WHOLE.replace("40800306:\tret", load, 1)
        status, said, _ = self.check(listing, "esp32s3")
        self.assertEqual(status, 1)
        self.assertIn("memcpy: 408002fa: l32r a8, 40800a04", said)
        self.assertEqual(self.check(listing.replace("40800a04", "40800a08"), "esp32s3")[0], 0)

    def test_an_xtensa_die_has_the_same_check(self):
        self.assertEqual(self.check(WHOLE + OTHER, "esp32s3")[0], 0)
        self.assertEqual(self.check(SECTIONS + OTHER, "esp32s3")[0], 1)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
