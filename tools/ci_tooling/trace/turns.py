#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Counts the turns of each loop while the tests run, and stops the test where a loop goes past its ceiling.

A person wrote each ceiling in tools/ci_tooling/trace/ceilings.txt, and a tool read the others from the head of a loop.
This tool writes a counter into each loop with a ceiling, in the sources of another copy of the tree. The loop takes the
value of its ceiling before its first turn. A turn past that value prints a line and ends the program.

A ceiling can have a name in the formulas and an expression here: `body_length=mmgr_cellul_len(b,MAX)`.

```
    python -m tools.ci_tooling.trace.turns COPY          write the counters into the src/ of a copy of the tree
    python -m tools.ci_tooling.trace.turns COPY --prove  the same, with one ceiling too small, which a test must find
    python -m tools.ci_tooling.trace.turns --run BUILD PROGRAMS.txt    run the test programs of a build of that copy
```

Build the copy with `-DCMAKE_C_FLAGS="-include COPY/turns.h"`.
"""

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys

from tools.ci_tooling.trace import matrix, wcet

HEADER = """#pragma once
__attribute__((unused, noinline, noreturn)) static void wcet_stop(const char *text, unsigned long size)
{
    // The call 1 of the kernel of x86-64 writes to a file, and the file 2 has the errors.
    unsigned long call = 1ul;
    __asm__ volatile("syscall" : "+a"(call) : "D"(2ul), "S"(text), "d"(size) : "rcx", "r11", "memory");
    __builtin_trap();
}
typedef unsigned long long wcet_count;
#define WCET_LOOP(order_, ceiling_) wcet_count wcet_most_##order_ = (ceiling_), wcet_turns_##order_ = 0ULL;
#define WCET_TURN(order_, text_) if (++wcet_turns_##order_ > wcet_most_##order_) { wcet_stop(text_, sizeof(text_) - 1ul); }
"""
# The loop whose ceiling --prove makes too small. Each program that adds a connection goes through it.
PLANT = "src/shared/utf8/utf8.c:protocore_utf8_valid:1"


def expression_of(ceiling):
    """What the loop computes: the part behind the name of a ceiling that has one."""
    named = re.match(r"^\w+=(?!=)(.*)$", ceiling)
    return named.group(1) if named else ceiling


def with_counters(path, sources, claims, plant=None):
    """(the text of a source with its counters, the loops that have one, the loops that cannot have one)."""
    text = matrix.rfc.read(os.path.join(sources.root, *path.split("/")))
    items, _, heads = sources.of(path)
    edits, done, left = [], [], []
    order = {}
    for spot, stated in zip(wcet.spots_in(text), heads):
        line = text.count("\n", 0, spot.start) + 1
        item = sources.item(path, line)
        order[item] = order.get(item, 0) + 1
        name = "%s:%s:%d" % (path, item.name if item else "?", order[item])
        ceiling = claims.get(name) or stated
        if ceiling is None or item is None or item.kind != "function":
            continue
        # A limit that the head of the loop declares has no value in front of the loop.
        head = text[spot.start : spot.body].split(";")[0]
        words = set(re.findall(r"[A-Za-z_]\w*", expression_of(ceiling)))
        if words & set(re.findall(r"\b(\w{1,99})\s{0,9}=(?!=)", head)) or text[spot.body] != "{":
            left.append(name)
            continue
        number = len(done) + 1
        value = "0" if name == plant else expression_of(ceiling)
        edits.append((spot.start, "WCET_LOOP(%d, %s) " % (number, value)))
        edits.append((spot.body + 1, ' WCET_TURN(%d, "WCET %s has more turns than its ceiling\\n")' % (number, name)))
        done.append(name)
    for at, words in sorted(edits, reverse=True):
        text = text[:at] + words + text[at:]
    return text, done, left


def write_all(copy, plant=None):
    """Writes the counters into each source of @p copy. It gives the loops with a counter and the loops with none."""
    claims, _, _ = wcet.read_register(matrix.rfc.read(wcet.REGISTER))
    sources = wcet.Sources(copy)
    done, left = [], []
    for base, _, names in os.walk(os.path.join(copy, "src")):
        for name in sorted(names):
            if not name.endswith((".c", ".h")):
                continue
            path = matrix.slashed(os.path.join(base, name), copy)
            text, some, others = with_counters(path, sources, claims["loop"], plant)
            done += some
            left += others
            if some:
                # A new file takes the place of the old one. Thus a copy made of links leaves the tree as it is.
                target = os.path.join(base, name)
                with open(target + ".turns", "w", encoding="utf-8", newline="\n") as out:
                    out.write(text)
                os.replace(target + ".turns", target)
    with open(os.path.join(copy, "turns.h"), "w", encoding="utf-8", newline="\n") as out:
        out.write(HEADER)
    unused = sorted(set(claims["loop"]) - set(done) - set(left))
    return done, left, [name for name in unused if name.startswith("src/")]


def run_one(program):
    """What is wrong with a run of one test program, or an empty text."""
    try:
        done = subprocess.run(
            [program], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300
        )
    except (OSError, subprocess.TimeoutExpired) as why:
        return "%s: %s" % (os.path.basename(program), why)
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    over = [line for line in lines if line.startswith("WCET ")]
    if over or done.returncode:
        return "%s: %s" % (os.path.basename(program), (over + lines[-1:] + ["no output"])[0])
    return ""


def run_all(build, names):
    """Runs each program, and gives the lines of what is wrong."""
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        return [line for line in pool.map(run_one, [os.path.join(build, name) for name in names]) if line]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("copy", nargs="?", help="another copy of the tree, which gets the counters")
    parser.add_argument("--prove", action="store_true")
    parser.add_argument("--run", nargs=2, metavar=("BUILD", "PROGRAMS"))
    args = parser.parse_args(argv)
    if args.run:
        names = matrix.rfc.read(args.run[1]).split()
        wrong = run_all(os.path.abspath(args.run[0]), names)
        print("\n".join(wrong + ["%d programs with a counter in each loop, %d wrong" % (len(names), len(wrong))]))
        return 1 if wrong or not names else 0
    if not args.copy:
        parser.error("give a copy of the tree")
    copy = os.path.abspath(args.copy)
    if os.path.realpath(copy) == os.path.realpath(matrix.ROOT):
        print("turns: this is the tree itself. Make a copy of it")
        return 1
    done, left, unused = write_all(copy, PLANT if args.prove else None)
    for name in left:
        print("no counter: %s" % name)
    for name in unused:
        print("no loop: %s" % name)
    print("%d loops with a counter, %d with none" % (len(done), len(left)))
    return 1 if unused else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
