#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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


SECTIONS = """
Idx Name          Size      VMA       LMA       File off  Algn
  2 .iram0.text   0001a000  408002dc  408002dc  000192dc  2**2
  9 .flash.text   000d1000  42000020  42000020  00040020  2**4
"""
GOOD = SECTIONS + (
    "408002dc <esp_flash_read>:\n408002dc:\tjalr\t604(ra) # 400004ac <memcpy>\n40800306:\tret\n\n"
    "40800700 <vendor>:\n40800700:\tjal\t42000100 <in_flash>\n"
)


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

    def test_a_call_of_the_rom_passes(self):
        self.assertEqual(self.check(GOOD), (0, "", ["riscv32-esp-elf-objdump"] * 2))

    def test_a_call_from_ram_into_the_flash_stops_the_build(self):
        status, said, _ = self.check(GOOD.replace("400004ac <memcpy>", "42007092 <memcpy>"))
        self.assertEqual(status, 1)
        self.assertIn("esp_flash_read: 408002dc: jalr 604(ra) # 42007092 <memcpy>", said)
        self.assertEqual(self.check(GOOD.replace("400004ac <memcpy>", "42007092 <protocore_esp_strcmp>"))[0], 1)

    def test_an_address_that_an_l32r_loads_counts(self):
        load = "408002dc:\tl32r\ta8, 40374530 <_iram_text_start+0x12c> (%s <memset>)\n"
        for address, status in (("42007092", 1), ("400011e8", 0)):
            listing = GOOD.replace("408002dc:\tjalr\t604(ra) # 400004ac <memcpy>\n", load % address)
            self.assertEqual(self.check(listing, "esp32s3")[0], status)

    def test_a_function_in_ram_uses_nothing_in_the_flash(self):
        for name in ("<memcpy>", "<protocore_esp_strlen>", "<strcmp>"):
            self.assertEqual(self.check(GOOD.replace("<vendor>", name), "esp32")[0], 1)

    def test_an_image_that_shows_no_flash_stops_the_build(self):
        status, said, _ = self.check(GOOD.replace(SECTIONS, ""))
        self.assertEqual(status, 1)
        self.assertIn("the image shows no section in the flash", said)

    def test_a_tool_that_fails_stops_the_build(self):
        status, said, _ = self.check(GOOD, code=1)
        self.assertEqual((status, said), (1, "ProtoCore: riscv32-esp-elf-objdump does not read the image\n"))


XTENSA_SECTIONS = """
  8 .iram0.text   000152cf  40080404  40080404  00020404  2**2
 22 .flash.text   000d1000  400d0020  400d0020  00040020  2**4
"""
# The octet 40081901 is between two blocks. objdump reads it as code, and the call at 40081907 is not there.
OUT_OF_STEP = (
    "400818f4 <protocore_esp_strcmp>:\n400818f4:\tentry\ta1, 32\n400818f7:\tl32i.n\ta13, a12, 0\n"
    "400818f9:\tcall8\t40081910 <_xt_tick>\n"
    "400818fc:\tbeq\ta13, a12, 40081902 <protocore_esp_strcmp+0xe>\n400818ff:\tretw.n\n"
    "40081901:\tmovf.s\tf11, f2, b0\n40081904:\tlsi\tf0, a7, 0x268\n"
    "40081907:\tcall8\t400f1310 <md5_block>\n4008190a:\tandb\tb0, b12, b12\n4008190d:\tretw.n\n\n"
    "40081910 <_xt_tick>:\n40081910:\tretw.n\n40081912:\tj\t40081912 <_xt_tick+0x2>\n"
)
IN_STEP = (
    "400818f4 <protocore_esp_strcmp>:\n400818f4:\tentry\ta1, 32\n"
    "40081902 <protocore_step_40081902>:\n40081902:\taddi\ta11, a11, 4\n"
    "40081905:\tbne\ta10, a11, 400818f7 <protocore_esp_strcmp+0x3>\n40081908:\tsub\ta6, a15, a10\n"
    "4008190b:\tmovi.n\ta2, 0\n4008190d:\tretw.n\n"
)
NAMES = "400818f4 g     F .iram0.text\t0000001b protocore_esp_strcmp\n40081910 g     F .iram0.text\t00000002 _xt_tick\n"


class ACodeListingOutOfStep(unittest.TestCase):
    """The check of an image of an Xtensa die. A stand-in for objdump reads the code again from a target."""

    def check(self, again, listing=OUT_OF_STEP):
        shared = Shared()
        run_extra_script(Env("esp32"), shared)
        env = Flags(ENV={"PATH": "bin"})
        env.subst = lambda name: {"$CC": "xtensa-esp32-elf-gcc.exe"}[name]
        os.makedirs(WORK, exist_ok=True)
        image = os.path.join(WORK, "firmware.elf")
        self.asked = []

        def tool(command, **_):
            if "objcopy" in command[0]:
                with open(command[1][1:], encoding="utf-8") as names:
                    self.asked.append(names.read().split())
                open(command[3], "wb").close()
                said = ""
            elif "-h" in command:
                said = XTENSA_SECTIONS
            elif "-t" in command:
                said = NAMES
            else:
                said = listing if command[-1] == image else again
            return types.SimpleNamespace(returncode=0, stdout=said.encode())

        with mock.patch("subprocess.run", side_effect=tool):
            with contextlib.redirect_stderr(io.StringIO()) as said:
                status = shared.replaced["LINKCOM"][1]([image], None, env)
        self.assertFalse([name for name in os.listdir(WORK) if name.startswith("firmware.elf.")])
        return status, said.getvalue()

    def test_a_call_that_is_not_there_passes(self):
        self.assertEqual(self.check(IN_STEP), (0, ""))
        self.assertEqual(
            self.asked, [["--add-symbol", "protocore_step_40081902=.iram0.text:0x14fe,function,local"]]
        )

    def test_a_call_that_the_listing_hides_stops_the_build(self):
        hidden = IN_STEP.replace("sub\ta6, a15, a10", "call8\t400f1000 <memcpy>")
        status, said = self.check(hidden)
        self.assertEqual(status, 1)
        self.assertIn("strcmp: 40081908: call8 400f1000 <memcpy>", said)
        self.assertNotIn("md5_block", said)

    def test_a_target_that_gives_no_code_ends_the_search(self):
        self.assertEqual(self.check("")[0], 1)
        self.assertEqual(len(self.asked), 1)

    def test_code_that_no_jump_gets_to_counts(self):
        lost = OUT_OF_STEP + "40081915:\tcall8\t400f1000 <memcpy>\n"
        status, said = self.check(IN_STEP, lost)
        self.assertEqual(status, 1)
        self.assertIn("_xt_tick: 40081915: call8 400f1000 <memcpy>", said)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
