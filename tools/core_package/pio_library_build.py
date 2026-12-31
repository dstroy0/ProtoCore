# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The PlatformIO extra script of the library: the headers of idemIP, the optimization at the link, and the
names of the C library.

On a RISC-V die, it also checks the string functions of the image, which must run while the flash is off.

library.json names this script in build.extraScript. Thus PlatformIO runs it for each build of the library.

idemIP includes its own headers as "src/...". Thus the directory of idemIP must be an include directory of each library.
The script adds it. A header that idemIP adds is then in reach with no change here.
"""

import heapq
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

RAM_CODE = ".iram0.text"
# A name that the check gives to the target of a jump, in a copy of the image.
STEP_NAME = "protocore_step_"
# The program does not go on behind one of these.
ENDS = frozenset("ret ret.n retw retw.n j jx ill ill.n rfe rfi rfwo rfwu rfde rfue rfme jr mret ebreak unimp".split())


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


class Step(object):
    """One instruction of a listing: its place, the function around it, and the place that it jumps to or calls."""

    def __init__(self, at, end, line, inside):
        words = line.split("\t")
        goes = re.search(r"\b([0-9a-f]+) <", words[-1]) if len(words) > 2 else None
        self.at = at
        self.end = min(end, at + 4)
        self.line = line
        self.inside = inside
        self.word = words[1].strip() if len(words) > 1 else ""
        self.calls = self.word.startswith(("call", "jal"))
        self.goes = int(goes[1], 16) if goes and self.word != "l32r" else None


def plain_name(symbol):
    """The name of a function without the prefix of the port and without the suffix that the compiler adds."""
    return symbol.removeprefix("protocore_esp_").partition(".")[0]


def steps_of(listing):
    """Each instruction of @p listing by its address."""
    lines = []
    inside = "?"
    for line in listing.splitlines():
        start = re.match(r"([0-9a-f]+)(?: <([^>]+)>:$|:\t)", line)
        if start and start[2] and not start[2].startswith(STEP_NAME):
            inside = plain_name(start[2])
        if start:
            lines.append((int(start[1], 16), None if start[2] else line, inside))
    ends = [at for at, _, _ in lines[1:]] + [lines[-1][0] + 4 if lines else 0]
    return {at: Step(at, end, line, name) for (at, line, name), end in zip(lines, ends) if line}


def follow(steps, functions):
    """The instructions that the program gets to from @p functions, and the targets that @p steps does not have.

    The code behind a call comes last, because a call that does not return can have octets behind it that are no code.
    """
    first, last = min(steps), max(steps)
    reached, inner, absent = set(), set(), set()
    ready = list(functions)
    behind_calls = []
    while ready or behind_calls:
        at = ready.pop() if ready else heapq.heappop(behind_calls)
        while at not in reached:
            if at not in steps:
                absent.add(at)
                break
            step = steps[at]
            reached.add(at)
            inner.update(range(at + 1, step.end))
            if step.goes is not None and not step.calls and first <= step.goes <= last:
                ready.append(step.goes)
            if step.word in ENDS or step.end in inner:
                break
            if step.calls:
                heapq.heappush(behind_calls, step.end)
                break
            at = step.end
    return reached, inner, absent


def in_step(listing, functions, decode):
    """The instructions of @p listing, with no line that lies across an instruction of the program.

    objdump reads one instruction behind the other. The linker puts octets between two blocks of an Xtensa die, and
    objdump reads them as code. Its next lines are then out of step: they show calls that are not there, and they hide
    calls that are there. A jump always goes to the start of an instruction. Thus @p decode reads the code again from
    each target that the listing does not have, until no target is absent.
    """
    steps = steps_of(listing)
    targets = {step.goes for step in steps.values() if step.goes is not None and not step.calls}
    if not steps or not any(min(steps) <= goes <= max(steps) and goes not in steps for goes in targets):
        return steps
    asked = set()
    while True:
        reached, inner, absent = follow(steps, functions())
        if absent <= asked:
            break
        asked |= absent
        for at, step in steps_of(decode(sorted(asked))).items():
            steps.setdefault(at, step)
    return {
        at: step
        for at, step in steps.items()
        if at in reached or (at not in inner and reached.isdisjoint(range(at, step.end)))
    }


def flash_uses(sections, steps):
    """The lines of @p steps in which code in RAM uses a string function in the flash.

    @p sections is the list of sections of objdump, and @p steps is the code in RAM. A call to the ROM is good, because
    the ROM stays readable. An l32r of an Xtensa die loads an address, and objdump shows that address in parentheses.
    A string function in RAM uses no address in the flash at all.
    """
    parts = re.findall(r"^ *\d+ \.flash\S* +([0-9a-f]+) +([0-9a-f]+) ", sections, re.MULTILINE)
    flash = [range(int(address, 16), int(address, 16) + int(size, 16)) for size, address in parts]
    if not flash:
        return ["the image shows no section in the flash"]
    found = []
    for _, step in sorted(steps.items()):
        for address, name in re.findall(r"\b([0-9a-f]+) <([^>]+)>", step.line):
            called = plain_name(name)
            if step.inside in STRING_FUNCTIONS or called in STRING_FUNCTIONS:
                if any(int(address, 16) in part for part in flash):
                    found.append("%s: %s" % (step.inside, " ".join(step.line.split())))
    return found


def check_ram_functions(target, source, env):
    """Stops the build of an image whose code in RAM calls a string function in the flash.

    Such an image stops with a cache error, on some dies before setup(). The link puts the code of MMgr into each
    string function in RAM, and a link with no optimization cannot do that.
    """
    image = str(target[0])
    copy = image + ".steps"
    names = image + ".names"

    def run(name, *options):
        tool = re.sub(r"gcc(?=(\.exe)?$)", name, env.subst("$CC"))
        done = subprocess.run([tool] + list(options), stdin=subprocess.DEVNULL, capture_output=True, env=env["ENV"])
        if done.returncode:
            raise OSError("%s does not read the image" % tool)
        return done.stdout.decode("utf-8", "replace")

    def functions():
        table = run("objdump", "-t", "-j", RAM_CODE, image)
        return [int(at, 16) for at in re.findall(r"^([0-9a-f]+) .{6}F \.iram0\.text\t", table, re.MULTILINE)]

    def decode(places):
        """The code of a copy that has a name at each of @p places. objdump starts again at each name."""
        base = int(re.search(r" \.iram0\.text +[0-9a-f]+ +([0-9a-f]+) ", sections)[1], 16)
        with open(names, "w", encoding="utf-8") as out:
            for at in places:
                out.write("--add-symbol %s%x=%s:0x%x,function,local\n" % (STEP_NAME, at, RAM_CODE, at - base))
        run("objcopy", "@" + names.replace("\\", "/"), image, copy)
        return run("objdump", "-d", "--no-show-raw-insn", "-j", RAM_CODE, copy)

    try:
        # With -j, objdump shows the one section in the list of the sections too. Thus the list has a run of its own.
        sections = run("objdump", "-h", image)
        listing = run("objdump", "-d", "--no-show-raw-insn", "-j", RAM_CODE, image)
        found = flash_uses(sections, in_step(listing, functions, decode))
    except OSError as error:
        sys.stderr.write("ProtoCore: %s\n" % error)
        return 1
    finally:
        for path in (copy, names):
            if os.path.exists(path):
                os.remove(path)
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
