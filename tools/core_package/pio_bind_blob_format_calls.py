# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The PlatformIO extra script of the library: finds the headers of idemIP, and binds the vendor archives.

library.json names this script in build.extraScript. Thus PlatformIO runs it for each build of the library.

idemIP includes its own headers as "src/...". Thus the directory of idemIP must be an include directory of each library.
The script adds it. A header that idemIP adds is then in reach with no change here.

The script also binds the format calls of the vendor archives before the link. It finds the vendor archives of the die in the framework-arduinoespressif32-libs package. It finds the binutils of the die in
its toolchain package. bind_blob_format_calls.bind_package then renames the references. An archive with no reference
stays as it is. Thus each build after the first changes nothing.
"""

import importlib.util
import inspect
import os

from SCons.Script import DefaultEnvironment

Import("env")  # noqa: F821 - PlatformIO gives Import to an extra script

TOOLCHAINS = {
    "xtensa": ("toolchain-xtensa-esp-elf", "xtensa-esp-elf-"),
    "riscv": ("toolchain-riscv32-esp", "riscv32-esp-elf-"),
}
XTENSA_DIES = ("esp32", "esp32s2", "esp32s3")


def bind_module():
    """Loads bind_blob_format_calls.py from the directory of this script.

    SCons runs this script with no __file__. The code frame of the script holds its path.
    """
    script_dir = os.path.dirname(os.path.abspath(inspect.getframeinfo(inspect.currentframe()).filename))
    specification = importlib.util.spec_from_file_location(
        "bind_blob_format_calls", os.path.join(script_dir, "bind_blob_format_calls.py")
    )
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def add_idemip_includes(shared):
    """Adds each installed idemIP to the include path of @p shared, and of each library that exists already.

    PlatformIO copies the shared environment into a library when it makes that library. Thus a library that it makes
    after this script takes the path from the copy, and one from before this script takes it here.
    """
    found = [os.path.join(os.path.abspath(storage), "idemIP") for storage in shared.GetLibSourceDirs()]
    found = [path for path in found if os.path.isfile(os.path.join(path, "src", "idemip.h"))]
    if found:
        for target in [shared] + [library.env for library in shared.get("__PIO_LIB_BUILDERS") or []]:
            target.AppendUnique(CPPPATH=found)


add_idemip_includes(DefaultEnvironment())

platform = env.PioPlatform()  # noqa: F821
die = env.BoardConfig().get("build.mcu", "esp32")  # noqa: F821
libs_dir = platform.get_package_dir("framework-arduinoespressif32-libs")
toolchain_name, tool_prefix = TOOLCHAINS["xtensa" if die in XTENSA_DIES else "riscv"]
toolchain_dir = platform.get_package_dir(toolchain_name)
if libs_dir and toolchain_dir and os.path.isdir(os.path.join(libs_dir, die)):
    bound = bind_module().bind_package(os.path.join(libs_dir, die), os.path.join(toolchain_dir, "bin", tool_prefix))
    print("ProtoCore: bound the format calls of %d vendor archives of %s" % (bound, die))
    # The archives are bound, by this build or by one before it. src/ports/esp/esp_format.c compiles only with this flag.
    env.Append(CPPDEFINES=[("PROTOCORE_BLOB_FORMAT_BOUND", 1)])  # noqa: F821
