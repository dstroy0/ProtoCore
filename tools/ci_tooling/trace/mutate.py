#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Whether the test of each clause finds a fault: each linked function goes empty, and a linked case must fail.

A case that enters a function can still test nothing of it. Thus this tool makes each linked function return at once,
with no value, or with zero and then with one. The faults are those of tracemutate.py of idemIP. The tool builds the test
programs of the linked cases again and runs them. A clause is sensitive when one of its cases fails on one of the faults.
Each program must pass before the first fault.

The part [insensitive] of register.txt has the clauses that are not. --check compares that list with the measurement in
both directions. The tool writes a fault into the source file, and it puts the text back after each one. Thus it needs a
tree that nobody works in, such as the one of CI.

```
    cmake -S test -B build/faults -G Ninja
    python -m tools.ci_tooling.trace.mutate build/faults --part 0/4 --check
    python -m tools.ci_tooling.trace.mutate build/faults --only RFC9112-9.6-MUST-3
```
"""

import argparse
import json
import os
import re
import subprocess
import sys

from tools.ci_tooling.trace import matrix

rfc, tracematrix = matrix.rfc, matrix.tracematrix
# idemIP has tracemutate, and matrix puts its folder on the path
import tracemutate  # noqa: E402

sys.path.insert(0, os.path.join(matrix.ROOT, "tools", "ci_tooling", "build"))
# gen_cmake writes test/CMakeLists.txt, and thus it has the names of the programs
import gen_cmake  # noqa: E402

ENVIRONMENTS = os.path.join(matrix.ROOT, "test", "test_matrix.json")
LINE = re.compile(r":(\w+):(PASS|FAIL|IGNORE)\b")
SECONDS = 120


def programs():
    """The test programs of each suite: the suites have the last name of their folder."""
    with open(ENVIRONMENTS, encoding="utf-8") as handle:
        environments = json.load(handle)["envs"]
    out = {}
    for name, one in environments.items():
        for test, program in gen_cmake.target_names(name, one.get("tests", [])).items() if one.get("tests") else ():
            out.setdefault(test.rsplit("/", 1)[-1], []).append(program)
    return out


def failures(text, code, cases):
    """The cases of @p cases that a run does not pass. A program that stops early passes only what it said before."""
    said = dict(LINE.findall(text))
    if code == 0:
        return set()
    return {case for case in cases if said.get(case) != "PASS"}


class Build:
    """A build folder of Ninja with the test programs."""

    def __init__(self, folder):
        self.folder = os.path.abspath(folder)
        self.said = ""

    def make(self, program):
        """Whether the program builds."""
        done = subprocess.run(
            ["ninja", "-C", self.folder, "env/" + program], stdin=subprocess.DEVNULL, capture_output=True, check=False
        )
        self.said = done.stdout.decode("utf-8", "replace")
        return done.returncode == 0

    def run(self, program):
        """The exit code and the output. A fault can take the end of a loop away. Thus each run has a limit."""
        command = [os.path.join(self.folder, "env", program)]
        try:
            done = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=SECONDS,
                cwd=matrix.ROOT,
                check=False,
            )
        except subprocess.TimeoutExpired as late:
            return 1, (late.stdout or b"").decode("utf-8", "replace")
        return done.returncode, done.stdout.decode("utf-8", "replace")


class Faults:
    """The cases that fail for each function, with each function measured one time."""

    def __init__(self, build, suites):
        self.build, self.suites = build, suites
        self.whole = {}
        self.known = {}

    def ready(self, program):
        """Whether the program passes with no fault. It must, or a failure proves nothing."""
        if program not in self.whole:
            if not self.build.make(program):
                raise SystemExit(f"{program} does not build with no fault:\n{self.build.said[-3000:]}")
            code, text = self.build.run(program)
            if code != 0:
                raise SystemExit(f"{program} does not pass with no fault:\n{text[-800:]}")
            self.whole[program] = {case for case, how in LINE.findall(text) if how == "PASS"}
        return self.whole[program]

    def found(self, item, cases):
        """The cases of @p cases that fail when the function @p item is empty."""
        left = {case for case in cases if (item, case) not in self.known}
        if left:
            path, _, name = item.rpartition(":")
            file = os.path.join(matrix.ROOT, *path.split("/"))
            with open(file, encoding="utf-8", newline="") as handle:
                text = handle.read()
            faults = tracemutate.faults(text, name)
            if not faults:
                raise SystemExit(f"{item}: the tool does not find the function")
            failed = set()
            try:
                for fault in faults:
                    failed |= self.with_fault(file, fault, left - failed)
            finally:
                with open(file, "w", encoding="utf-8", newline="") as handle:
                    handle.write(text)
            for case in left:
                self.known[item, case] = case in failed
        return {case for case in cases if self.known[item, case]}

    def with_fault(self, file, fault, cases):
        """The cases that fail with the text @p fault in the file."""
        by_program = {}
        for case in cases:
            suite, name = case.split(".", 1)
            for program in self.suites.get(suite, []):
                if name in self.ready_clean(program):
                    by_program.setdefault(program, set()).add(name)
        with open(file, "w", encoding="utf-8", newline="") as handle:
            handle.write(fault)
        failed = set()
        for program, names in by_program.items():
            # The compiler refuses a value that the type does not have, and that fault then proves nothing.
            if self.build.make(program):
                code, text = self.build.run(program)
                bad = failures(text, code, names)
                failed |= {case for case in cases if case.split(".", 1)[1] in bad}
        return failed

    def ready_clean(self, program):
        """The cases that the program passes with no fault. The first call must come before a fault is in the tree."""
        return self.whole.get(program, set())

    def prepare(self, cases):
        """Build and run each program of the cases with no fault."""
        for suite in sorted({case.split(".", 1)[0] for case in cases}):
            for program in self.suites.get(suite, []):
                self.ready(program)


def clauses(table, only):
    """The traced clauses with their functions and their cases, in the order of their functions."""
    functions = table.tree.functions()
    out = []
    for ident, row in table.rows.items():
        cases = {one for one in row.evidence if not one.startswith("lean:")}
        if table.decision(row) != "traced" or not cases or (only and ident not in only):
            continue
        # A macro has no body to empty. Thus its clause takes the functions that use it.
        code = {one for one in row.code if one in functions} or table.tree.executes(row.code)
        out.append((sorted(code), ident, cases))
    return sorted(out, key=lambda one: (one[0], one[1]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build", metavar="DIR", help="a build folder of test/ for Ninja")
    parser.add_argument("--part", default="0/1", metavar="N/COUNT", help="one of COUNT equal parts of the clauses")
    parser.add_argument("--only", metavar="CLAUSE", action="append", help="measure this clause alone")
    parser.add_argument("--check", action="store_true", help="fail when [insensitive] and the measurement differ")
    args = parser.parse_args(argv)
    part, count = (int(one) for one in args.part.split("/"))

    matrix.set_for_this_tree()
    register = tracematrix.read_register(rfc.read(tracematrix.REGISTER))
    table = tracematrix.Matrix(tracematrix.read_corpus(), tracematrix.read_tree(), register)
    rows = clauses(table, args.only)
    rows = rows[len(rows) * part // count : len(rows) * (part + 1) // count]
    if not rows:
        raise SystemExit("the part has no clause")

    faults = Faults(Build(args.build), programs())
    idle = []
    for code, ident, cases in rows:
        faults.prepare(cases)
        # The first function that a case protects is sufficient.
        if not any(faults.found(item, cases) for item in code):
            idle.append(ident)
            print(f"{ident}: no linked case fails when {' or '.join(code)} is empty", flush=True)
    print(f"{len(rows)} clauses, {len({item for item, _ in faults.known})} functions with a fault, {len(idle)} idle")

    listed = {ident for ident in register.insensitive if ident in {row[1] for row in rows}}
    for ident in sorted(listed - set(idle)):
        print(f"{ident} finds a fault, and its line in [insensitive] must go")
    return 1 if args.check and listed != set(idle) else 0


if __name__ == "__main__":
    sys.exit(main())
