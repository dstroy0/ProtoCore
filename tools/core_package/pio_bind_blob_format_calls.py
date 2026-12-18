# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The PlatformIO extra script of the library: binds the format calls of the vendor archives before the link.

library.json names this script in build.extraScript. Thus PlatformIO runs it for each build of the library. It finds
the vendor archives of the die in the framework-arduinoespressif32-libs package. It finds the binutils of the die in
its toolchain package. bind_blob_format_calls.bind_package then renames the references. An archive with no reference
stays as it is. Thus each build after the first changes nothing.
"""

import importlib.util
import inspect
import os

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
