#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Measures how long each entry of the library takes in the tests, by the monotonic clock of the host.

The compiler puts a call at the start and at the end of each function. One run of a test program measures the functions of
one depth: main has the depth 0, and the test that it calls has the depth 1. The functions inside them only count. The next
runs take the next depth. The count of an inner function takes some nanoseconds, and it stays in the number. Thus a time
can be too long, and it is never too short.

A program runs some times for each depth, and each call of a function has its least time. The time of an entry is then
the most of its calls. The interrupts of the machine thus go out of the number. It is the worst time that a test saw, and
it is no bound. It has in it the functions that the entry calls, the callbacks of the test, and the board functions of the
host. A program whose calls are not the same in each run gives no time.

```
    python -m tools.ci_tooling.trace.measure --prepare OUT              compile the hooks that a build needs
    python -m tools.ci_tooling.trace.measure BUILD PROGRAMS.txt --write measure, and write the times into docs/wcet.tsv
```

Build with the flags that --prepare prints.
"""

import argparse
import concurrent.futures
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib

from tools.ci_tooling.trace import matrix, wcet

RUNS = 5
# The most seconds of one run, and the most functions that are open at one time.
SLOW, DEPTHS = 10, 200
# The two records of wcet_hooks.c.
HEAD, ROW = struct.Struct("<QQQQ"), struct.Struct("<IIII")
HOOKS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wcet_hooks.c")


def prepare(out):
    """Compiles the hooks, and gives the flags of the build."""
    os.makedirs(out, exist_ok=True)
    # The name has the content in it. A build thus links its programs again when the hooks change.
    target = os.path.join(out, "wcet_hooks_%08x.o" % zlib.crc32(matrix.rfc.read(HOOKS).encode()))
    folders = ("src", "include/embedded_types/include")
    words = ["-I%s" % os.path.join(matrix.ROOT, *folder.split("/")) for folder in folders]
    subprocess.run(["gcc", "-O2", *words, "-c", HOOKS, "-o", target], check=True)
    # The functions of the dependencies and of the test framework have no hook. Their time is in the entry that calls them.
    quiet = "-finstrument-functions -finstrument-functions-exclude-file-list=/include/,/libdeps/,unity.c"
    return '-DCMAKE_C_FLAGS="%s" -DCMAKE_EXE_LINKER_FLAGS="%s"' % (quiet, target)


def names_of(program, tool="nm"):
    """({place: name}, the place where the program starts) of the functions of a program."""
    listing = subprocess.run([tool, program], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8", "replace")
    listing = "\n".join(listing.splitlines())
    rows = re.findall(r"^([0-9a-f]+) (\w) (\S+)$", listing, re.M)
    start = next((int(at, 16) for at, _, name in rows if name == "__executable_start"), 0)
    return {int(at, 16) - start: re.sub(r"\..*$", "", name) for at, kind, name in rows if kind in "tT"}


def runs_of(program, folder, depth):
    """(the rows of one depth, the step of the clock, what is wrong)."""
    with open(os.path.join(folder, "wcet.sheet"), "wb") as handle:
        handle.write(HEAD.pack(0, 0, 0, depth))
    for _ in range(RUNS):
        try:
            done = subprocess.run([program], cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=SLOW, check=False)  # fmt: skip
        except subprocess.TimeoutExpired:
            return [], 0, "a run takes more than %d s" % SLOW
        if done.returncode:
            return [], 0, "the program ends with %d" % done.returncode
        with open(os.path.join(folder, "wcet.most"), "rb") as handle:
            most = handle.read()
        count, other, step, _ = HEAD.unpack_from(most)
        if other:
            return [], 0, "its calls are not the same in each run"
        if not count:
            return [], step, ""
    return list(ROW.iter_unpack(most[HEAD.size :])), step, ""


def measure_one(out, program):
    """(the name of the program, {function: (nanoseconds, test)}, the step of the clock, what is wrong)."""
    label = os.path.basename(program)
    folder = os.path.join(out, label)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    found, names, worst_step = {}, names_of(program), 0
    try:
        for depth in range(DEPTHS):
            rows, step, why = runs_of(program, folder, depth)
            worst_step = max(worst_step, step)
            if why:
                return label, {}, 0, why
            if not rows:
                break
            for place, least, *outer in rows:
                name = names.get(place)
                if name and least >= found.get(name, (0, ""))[0]:
                    around = [names.get(one, "") for one in outer]
                    found[name] = (least, next((one for one in around if one.startswith("test_")), "main"))
    except OSError as why:
        return label, {}, 0, str(why)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return label, found, worst_step, ""


def shown(nanoseconds, step):
    """A time with three digits. The clock moves in steps, and it does not see a time below one."""
    if nanoseconds <= step:
        return "below %d ns" % step
    for unit, size in (("s", 1e9), ("ms", 1e6), ("us", 1e3)):
        if nanoseconds >= size:
            return "%.3g %s" % (nanoseconds / size, unit)
    return "%d ns" % nanoseconds


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("build", nargs="?")
    parser.add_argument("programs", nargs="?")
    parser.add_argument("--prepare", metavar="OUT")
    parser.add_argument("--out", default="build/measure")
    parser.add_argument("--jobs", type=int, default=4, help="programs at one time. More of them make the times longer")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.prepare:
        print(prepare(os.path.abspath(args.prepare)))
        return 0
    if not args.programs:
        parser.error("give a build and a list of its programs")
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    programs = [os.path.join(os.path.abspath(args.build), name) for name in matrix.rfc.read(args.programs).split()]
    worst, bad, step = {}, [], 0
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for label, found, one_step, why in pool.map(lambda program: measure_one(out, program), programs):
            step = max(step, one_step)
            if why:
                bad.append("%s: %s" % (label, why))
            for name, (took, test) in found.items():
                if took >= worst.get(name, (0, ""))[0]:
                    worst[name] = (took, "%s.%s" % (label, test))
    print("\n".join(bad))
    entries = [line.split("\t")[0].rpartition(":")[2] for line in matrix.rfc.read(wcet.TABLE).split("\n")[1:] if line]
    times = {name: "%s in %s" % (shown(took, step), where) for name, (took, where) in worst.items()}
    print("The clock moves in steps of %d ns" % step)
    print("%d programs, %d with no time. %d of %d entries have a time" %
          (len(programs), len(bad), sum(name in times for name in entries), len(entries)))  # fmt: skip
    if args.write:
        table = wcet.with_times(matrix.rfc.read(wcet.TABLE), times)
        with open(wcet.TABLE, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(table)
    return 0 if worst else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
