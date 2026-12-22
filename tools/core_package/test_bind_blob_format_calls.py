#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for bind_blob_format_calls and for pio_bind_blob_format_calls, its PlatformIO extra script.
#
#   Usage:  python tools/core_package/test_bind_blob_format_calls.py
#
# A stand-in replaces subprocess.run. It answers nm from a table and records each objcopy call, and thus no binutils
# run. A stand-in env takes the place of the PlatformIO env. The archives are empty files under
# build/test_bind_blob_format_calls/.

import contextlib
import io
import os
import runpy
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import bind_blob_format_calls as bind

WORK = os.path.join(ROOT, "build", "test_bind_blob_format_calls")
PIO_SCRIPT = os.path.join(HERE, "pio_bind_blob_format_calls.py")


class Binutils(object):
    """Takes the place of subprocess.run. nm answers from names, a table of archive name to listing."""

    def __init__(self, names):
        self.names = names
        self.calls = []

    def __call__(self, arguments, **options):
        self.calls.append(list(arguments))
        if arguments[0].endswith("nm"):
            listing = self.names.get(os.path.basename(arguments[-1]), "")
            return types.SimpleNamespace(stdout=listing, returncode=0)
        return types.SimpleNamespace(stdout="", returncode=0)


@contextlib.contextmanager
def binutils(names):
    stand_in = Binutils(names)
    old = subprocess.run
    subprocess.run = stand_in
    try:
        yield stand_in
    finally:
        subprocess.run = old


def package(*archives):
    """Makes a package under WORK with each archive, as lib/x.a or ld/y.a, and gives its path."""
    shutil.rmtree(WORK, ignore_errors=True)
    for archive in archives:
        path = os.path.join(WORK, "pkg", archive)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").close()
    return os.path.join(WORK, "pkg")


def quiet(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call(*args)
    return result, out.getvalue()


class TheBinding(unittest.TestCase):
    def test_each_referenced_name_is_renamed_and_a_clean_archive_stays(self):
        libs = package("lib/libone.a", "lib/libclean.a", "ld/libtwo.a")
        names = {
            "libone.a": "         U printf\n         U memcpy\n00000000 T own\n         U puts\n",
            "libtwo.a": "         U fwrite\n\n",
        }
        with binutils(names) as tools:
            bound, said = quiet(bind.bind_package, libs, "/bin/x-")
        self.assertEqual(bound, 2)
        copies = [call for call in tools.calls if call[0] == "/bin/x-objcopy"]
        # The tool takes the archives in sorted order of path, and ld/ sorts before lib/.
        self.assertEqual(copies[0][1:3], ["--redefine-sym", "fwrite=protocore_blob_fwrite"])
        self.assertEqual(
            copies[1][1:5],
            ["--redefine-sym", "printf=protocore_blob_printf", "--redefine-sym", "puts=protocore_blob_puts"],
        )
        self.assertIn("bound lib/libone.a: printf puts", said)
        self.assertIn("bound ld/libtwo.a: fwrite", said)

    def test_main_with_the_wrong_count_of_arguments_prints_the_usage(self):
        old = sys.argv
        sys.argv = ["bind_blob_format_calls.py"]
        try:
            result, said = quiet(bind.main)
        finally:
            sys.argv = old
        self.assertEqual(result, 2)
        self.assertIn("tool_prefix", said)

    def test_the_script_runs_as_a_program(self):
        libs = package("lib/libone.a")
        old = sys.argv
        sys.argv = ["bind_blob_format_calls.py", libs, "/bin", "x-"]
        try:
            with binutils({"libone.a": "U putchar\n"}):
                with self.assertRaises(SystemExit) as stop:
                    quiet(runpy.run_path, os.path.join(HERE, "bind_blob_format_calls.py"), None, "__main__")
        finally:
            sys.argv = old
        self.assertEqual(stop.exception.code, 0)


class Platform(object):
    def __init__(self, packages):
        self.packages = packages

    def get_package_dir(self, name):
        return self.packages.get(name)


class Env(object):
    def __init__(self, packages, mcu):
        self.platform = Platform(packages)
        self.mcu = mcu
        self.appended = []

    def PioPlatform(self):
        return self.platform

    def BoardConfig(self):
        mcu = self.mcu
        return types.SimpleNamespace(get=lambda key, default: mcu if mcu else default)

    def Append(self, **values):
        self.appended.append(values)


class Shared(object):
    """The shared environment of PlatformIO, with the storage directories and the libraries that it made already."""

    def __init__(self, storages=(), libraries=None):
        self.storages = storages
        self.libraries = libraries
        self.paths = []

    def GetLibSourceDirs(self):
        return self.storages

    def get(self, name):
        return self.libraries if name == "__PIO_LIB_BUILDERS" else None

    def AppendUnique(self, CPPPATH):
        self.paths += [path for path in CPPPATH if path not in self.paths]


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
        run_extra_script(Env({}, "esp32"), shared)
        want = [os.path.join(os.path.abspath(storage), "idemIP")]
        self.assertEqual((shared.paths, made.env.paths), (want, want))

    def test_a_build_with_no_library_yet_sets_the_shared_path(self):
        storage = package("idemIP/src/idemip.h")
        shared = Shared([storage])
        run_extra_script(Env({}, "esp32"), shared)
        self.assertEqual(len(shared.paths), 1)

    def test_a_storage_with_no_idemip_adds_nothing(self):
        made = types.SimpleNamespace(env=Shared())
        shared = Shared([package("MMgr/src/a.h")], [made])
        run_extra_script(Env({}, "esp32"), shared)
        self.assertEqual((shared.paths, made.env.paths), ([], []))


class TheExtraScript(unittest.TestCase):
    def test_an_xtensa_die_binds_its_archives_and_sets_the_flag(self):
        libs = package("esp32s3/lib/libone.a")
        env = Env({"framework-arduinoespressif32-libs": libs, "toolchain-xtensa-esp-elf": "/tc"}, "esp32s3")
        with binutils({"libone.a": "U printf\n"}) as tools:
            said = run_extra_script(env)
        self.assertIn("bound the format calls of 1 vendor archives of esp32s3", said)
        self.assertTrue(tools.calls[0][0].replace("\\", "/").endswith("/tc/bin/xtensa-esp-elf-nm"))
        self.assertEqual(env.appended, [{"CPPDEFINES": [("PROTOCORE_BLOB_FORMAT_BOUND", 1)]}])

    def test_a_riscv_die_takes_the_riscv_toolchain(self):
        libs = package("esp32c6/lib/libone.a")
        env = Env({"framework-arduinoespressif32-libs": libs, "toolchain-riscv32-esp": "/rv"}, "esp32c6")
        with binutils({}) as tools:
            said = run_extra_script(env)
        self.assertIn("of 0 vendor archives of esp32c6", said)
        self.assertTrue(tools.calls[0][0].replace("\\", "/").endswith("/rv/bin/riscv32-esp-elf-nm"))

    def test_a_board_with_no_mcu_is_an_esp32(self):
        libs = package("esp32/lib/libone.a")
        env = Env({"framework-arduinoespressif32-libs": libs, "toolchain-xtensa-esp-elf": "/tc"}, None)
        with binutils({}):
            said = run_extra_script(env)
        self.assertIn("vendor archives of esp32", said)

    def test_no_package_binds_nothing(self):
        for packages in ({}, {"framework-arduinoespressif32-libs": WORK}, {"toolchain-xtensa-esp-elf": "/tc"}):
            env = Env(packages, "esp32")
            with binutils({}) as tools:
                said = run_extra_script(env)
            self.assertEqual((said, tools.calls, env.appended), ("", [], []))

    def test_a_package_with_no_directory_of_the_die_binds_nothing(self):
        libs = package("esp32/lib/libone.a")
        env = Env({"framework-arduinoespressif32-libs": libs, "toolchain-xtensa-esp-elf": "/tc"}, "esp32s2")
        with binutils({}) as tools:
            said = run_extra_script(env)
        self.assertEqual((said, tools.calls), ("", []))


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
