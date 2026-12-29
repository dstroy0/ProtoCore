# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The PlatformIO extra script of the library: the headers of idemIP, the optimization at the link, and the
names of the C library.

On a RISC-V die, it also checks the string functions of the image, which must run while the flash is off.

library.json names this script in build.extraScript. Thus PlatformIO runs it for each build of the library.

idemIP includes its own headers as "src/...". Thus the directory of idemIP must be an include directory of each library.
The script adds it. A header that idemIP adds is then in reach with no change here.
"""

import inspect
import os
import re
import subprocess
import sys

from SCons.Script import DefaultEnvironment

Import("env")  # noqa: F821 - PlatformIO gives Import to an extra script

LTO_FLAGS = ["-flto=auto", "-ffat-lto-objects"]
LTO_LIBRARIES = ("idemIP", "MMgr")

# The flash driver of Espressif calls some of these while the die cannot read its flash. The file esp_string.c puts
# a part of them in RAM, and the die decides which part.
STRING_FUNCTIONS = (
    "memcpy",
    "memset",
    "memcmp",
    "strlen",
    "strcmp",
    "memmove",
    "strcpy",
    "strncpy",
    "strncmp",
    "strnlen",
    "strchr",
    "strlcpy",
    "strcat",
    "strrchr",
    "strstr",
    "bzero",
    "memchr",
    "strspn",
    "strcspn",
    "strlcat",
    "strcasestr",
    "strcasecmp",
    "strncasecmp",
)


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


def link_flags(target, source, env, for_signature):
    """The link options with -flto in the place of -fno-lto.

    The link options of the framework hold -fno-lto, which stops the optimization of each object. PlatformIO copies the
    options of each library into the program after this script runs. Thus SCons calls this function at the link.
    """
    return [flag for flag in env.get("LINKFLAGS", []) if flag != "-fno-lto"] + ["-flto=auto"]


def add_link_time_optimization(shared, own):
    """Builds ProtoCore, idemIP and MMgr with link-time optimization.

    MMgr has its word access in functions of one source file. Only the linker can put them into the loops of the other
    files, and without that each word costs a call. The core of the framework and its archives stay as they are.

    src/ports/esp/esp_string.c includes mmgr_string_shim.c of MMgr, and puts a part of it in RAM. Thus MMgr itself
    builds with no such file.
    """
    own.Append(CCFLAGS=LTO_FLAGS)
    storages = [os.path.abspath(storage) for storage in shared.GetLibSourceDirs()]
    roots = tuple(os.path.normcase(os.path.join(root, name)) + os.sep for root in storages for name in LTO_LIBRARIES)

    def optimize(target, node):
        if not os.path.normcase(node.srcnode().get_abspath()).startswith(roots):
            return node
        if os.path.basename(node.srcnode().get_abspath()) == "mmgr_string_shim.c":
            return None
        return target.Object(node, CCFLAGS=target["CCFLAGS"] + LTO_FLAGS)

    for target in [shared] + [library.env for library in shared.get("__PIO_LIB_BUILDERS") or []]:
        target.AddBuildMiddleware(optimize)
    # An action on the program is not safe here: PlatformIO loses it where an older program is in the build directory.
    shared.Replace(
        PROTOCORE_LINKFLAGS=link_flags,
        LINKCOM=[shared["LINKCOM"].replace("$LINKFLAGS", "$PROTOCORE_LINKFLAGS"), check_ram_functions],
    )


def flash_uses(listing):
    """The lines of @p listing in which code in RAM uses a string function in the flash.

    @p listing is the output of objdump: the sections of the image, and the code in RAM. A call to the ROM is good, because
    the ROM stays readable. An l32r of an Xtensa die loads an address, and objdump shows that address in parentheses.
    A string function in RAM uses no address in the flash at all.
    """
    sections = re.findall(r"^ *\d+ \.flash\S* +([0-9a-f]+) +([0-9a-f]+) ", listing, re.MULTILINE)
    flash = [range(int(address, 16), int(address, 16) + int(size, 16)) for size, address in sections]
    if not flash:
        return ["the image shows no section in the flash"]
    found = []
    inside = "?"
    for line in listing.splitlines():
        start = re.match(r"[0-9a-f]+ <([^>]+)>:$", line)
        if start:
            inside = re.sub(r"^protocore_esp_|\..*$", "", start[1])
            continue
        for address, name in re.findall(r"\b([0-9a-f]+) <([^>]+)>", line):
            called = re.sub(r"^protocore_esp_|\..*$", "", name)
            if inside in STRING_FUNCTIONS or called in STRING_FUNCTIONS:
                if any(int(address, 16) in part for part in flash):
                    found.append("%s: %s" % (inside, " ".join(line.split())))
    return found


def check_ram_functions(target, source, env):
    """Stops the build of an image whose code in RAM calls a string function in the flash.

    Such an image stops with a cache error, on some dies before setup(). The link puts the code of MMgr into each
    string function in RAM, and a link with no optimization cannot do that.
    """
    tool = re.sub(r"gcc(?=(\.exe)?$)", "objdump", env.subst("$CC"))
    # With -j, objdump shows the one section in the list of the sections too. Thus the list has a run of its own.
    listing = ""
    for options in (["-h"], ["-d", "--no-show-raw-insn", "-j", ".iram0.text"]):
        command = [tool] + options + [str(target[0])]
        run = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, env=env["ENV"])
        if run.returncode:
            sys.stderr.write("ProtoCore: %s does not read the image\n" % tool)
            return 1
        listing += run.stdout.decode("utf-8", "replace")
    found = flash_uses(listing)
    for line in found:
        sys.stderr.write("ProtoCore: code in RAM calls a string function in the flash: %s\n" % line)
    return 1 if found else 0


def add_linker_names(shared, own):
    """Puts src/<die>/protocore_names.ld of the library into the link, and the function that reads a beacon.

    The file has the names of the C library that the image takes from src/ports/esp. The radio library reads each
    beacon through src/ports/esp/esp_wifi_start.c.
    """
    die = own.BoardConfig().get("build.mcu", "esp32")
    script_dir = os.path.dirname(os.path.abspath(inspect.getframeinfo(inspect.currentframe()).filename))
    linker_file = os.path.join(script_dir, "..", "..", "src", die, "protocore_names.ld")
    shared.Append(LINKFLAGS=["-T", os.path.normpath(linker_file), "-Wl,--wrap=ieee80211_parse_beacon"])


add_idemip_includes(DefaultEnvironment())
add_link_time_optimization(DefaultEnvironment(), env)  # noqa: F821
add_linker_names(DefaultEnvironment(), env)  # noqa: F821
