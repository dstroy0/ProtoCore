#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The machine code of the library, from the source through the IR to the instructions, for each compiler.

The reader of the IR and of the disassembly is that of idemIP, in deps/idemIP/test/verify/verify.py. This file gives
it the objects of this tree. A source of src/ has one object for each compiler here, with the command of the host build
that turns the most features on.

The object has no link-time optimization. Thus a function stays in the object of its file. A clause can have its code
only with other features. The other commands of that source then get their objects too.

  ir        Clang makes the IR of each source, and then an object from the IR. Each function of it must have the
            instructions of the direct compile. Thus the IR that a person reads is the program.
  code      Each instruction goes back to its function in src/. An instruction with no source fails. A clause of the
            matrix with code must have instructions in each build.
  behavior  Each test program of two builds must print the same text. One build is of GCC and the other is of Clang.

For each function that carries a clause, OUT/audit has the text of the clause, the IR, and the instructions of each
compiler. OUT/clauses.tsv has each clause with its functions.

```
    python -m tools.ci_tooling.trace.machine objects OUT BUILD
    python -m tools.ci_tooling.trace.machine behavior BUILD BUILD
    python -m tools.ci_tooling.trace.machine prove OUT BUILD
    python -m tools.ci_tooling.trace.machine prove-behavior BUILD BUILD
```

BUILD is the folder of a build of test/ with Ninja. `prove` puts a defect of each kind into a copy of a source, and
each part must name it. `prove-behavior` makes one test fail in the build of Clang alone. It needs Linux, GCC, GCC 14, Clang and llvm-objdump.
"""

import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys

from tools.ci_tooling.check import check_libc
from tools.ci_tooling.trace import matrix

sys.path.insert(0, os.path.join(matrix.IDEMIP, "test", "verify"))

import verify  # noqa: E402  the folder goes on the path first

# The name of a build, and its compiler. The port of the host has the kernel calls of 64-bit processors alone. Thus no
# build here has the 32-bit pointers of the boards.
KINDS = (("gcc", "gcc"), ("gcc-14", "gcc-14"), ("clang", "clang"))
FRONT = "clang"
LIMIT_S = 300
WORKERS = os.cpu_count() or 2


def words_of(line, target, compiler):
    """The words of one compile, with the lines of the source in the object."""
    words = check_libc.object_command(line, target, compiler)
    return words[:1] + ["-g", "-w"] + words[1:]


def commands_in(build):
    """{source: each compile of it, the longest one first}. Two compiles with the same options are one."""
    listing = check_libc.run(["ninja", "-C", build, "-t", "commands"], None) or ""
    out = {}
    for line in listing.splitlines():
        for path in check_libc.commands_of(line):
            options = frozenset(word for word in line.split() if word.startswith("-D"))
            out.setdefault(path, {}).setdefault(options, line)
    return {path: sorted(lines.values(), key=len, reverse=True) for path, lines in sorted(out.items())}


def rows_of(sources, build, out, kinds=KINDS):
    """{name of a build: [(source, object, words, folder)]}: one object for each source, by the command that it has."""
    rows = {}
    for name, compiler in kinds:
        folder = os.path.join(out, "objects", name)
        shutil.rmtree(folder, ignore_errors=True)
        os.makedirs(folder)
        rows[name] = []
        for path, line in sorted(sources.items()):
            source = matrix.slashed(path, matrix.ROOT)
            target = os.path.join(folder, source.replace("/", "_")[:-2] + ".o")
            rows[name].append((source, target, words_of(line, target, compiler), build))
    return rows


def compiled(name, row):
    """What is wrong with one compile, or nothing."""
    source, _, words, where = row
    done = subprocess.run(words, cwd=where, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    said = done.stdout.decode("utf-8", "replace").splitlines()
    first = next((line for line in said if "error" in line), "exit %d" % done.returncode)
    return ["%s: %s does not compile: %s" % (name, source, first)] if done.returncode else []


def compile_all(rows):
    """Compiles each source for each build. Gives what is wrong."""
    pairs = [(name, row) for name, listed in rows.items() for row in listed]
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        return [one for wrong in pool.map(lambda pair: compiled(*pair), pairs) for one in wrong]


def read_matrix():
    """The matrix of this tree."""
    matrix.set_for_this_tree()
    tool = matrix.tracematrix
    register = tool.read_register(matrix.rfc.read(matrix.REGISTER))
    return tool.Matrix(matrix.read_corpus(), matrix.read_tree(), register)


def clauses_in(whole, sources):
    """(the clauses with code in @p sources, the ones whose code is in no file of the host build)."""
    inside, outside = [], []
    for ident, text, names in verify.clauses_of(whole, set(whole.tree.where)):
        files = {whole.tree.where[name].rpartition(":")[0] for name in names if name in whole.tree.where}
        there = any(path in sources or path.endswith(".h") for path in files)
        (inside if there else outside).append((ident, text, names))
    return inside, outside


def set_the_reader(rows):
    """Gives the reader of idemIP the objects of this tree."""
    verify.ROOT = matrix.ROOT
    verify.commands = lambda name: rows[name]
    verify.group_of = lambda name: ""


def matrix_path(source):
    """The whole path of a source of this tree."""
    return os.path.join(matrix.ROOT, *source.split("/"))


def read_objects(rows, out, objdump):
    """(what is wrong, the IR of each source, what the front end says, the instructions of each build)."""
    set_the_reader(rows)
    problems, texts, front = verify.ir(FRONT, out, objdump)
    by_line, found = verify.functions_by_line(), {}
    with concurrent.futures.ProcessPoolExecutor(min(len(rows), WORKERS)) as pool:
        ends = {name: pool.submit(code_of, name, rows, by_line, objdump) for name in rows}
        for name, end in ends.items():
            found[name], lost = end.result()
            problems += ["%s: %s" % (name, one) for one in lost]
    return problems, texts, front, found


def add_other_features(ident, names, whole, parts, more, objdump):
    """Reads the other compiles of the sources of a clause, up to one that has its code in each build.

    @p parts is what read_objects gave. It gets the IR and the instructions of that compile. @p more has the commands of
    each source, the build and the folder for the objects. Gives what is wrong with the compiles."""
    commands, build, out = more
    _, texts, known, found = parts
    wrong = []
    for path in sorted({whole.tree.where[name].rpartition(":")[0] for name in names if name in whole.tree.where}):
        lines = commands.get(path, [])
        for order, line in enumerate(lines[1:]):
            folder = os.path.join(out, "features", ident, str(order))
            rows = rows_of({matrix_path(path): line}, build, folder)
            bad = compile_all(rows)
            if bad:
                return wrong + bad
            bad, ir, front, code = read_objects(rows, folder, objdump)
            wrong += bad
            if all(any(code[kind].get(name) for name in names) for kind in code):
                for kind, functions in code.items():
                    for name in names:
                        found[kind].setdefault(name, functions.get(name, []))
                texts[path] = texts.get(path, "") + ir.get(path, "")
                known[0].update(front[0])
                return wrong
    return wrong


def check_objects(rows, whole, out, more=None):
    """What is wrong with the objects: a function with other instructions from its IR, code with no source, or a clause
    with no code."""
    objdump = verify.objdump_name()
    parts = read_objects(rows, out, objdump)
    problems, texts, front, found = parts
    clauses, outside = clauses_in(whole, {row[0] for row in rows[FRONT]})
    for ident, _, names in clauses if more else ():
        if verify.clause_problems([(ident, "", names)], found, {"": front}):
            problems += add_other_features(ident, names, whole, parts, more, objdump)
    absent = verify.clause_problems(clauses, found, {"": front})
    problems += absent
    verify.write_tables(out, clauses, found, {"": front})
    count = verify.write_audit(out, whole, clauses, found, {"": texts}, {"": front})
    print("code      %d clauses in %d functions, %d with no code" % (len(clauses), count, len(absent)))
    print("          %d clauses with code that the host build does not have" % len(outside))
    for name, functions in found.items():
        print(
            "          %-10s %5d functions, %7d instructions"
            % (name, len(functions), sum(map(len, functions.values())))
        )
    return problems


def code_of(name, rows, by_line, objdump):
    """The instructions of each function of one build, in a process of its own."""
    set_the_reader(rows)
    return verify.code(name, {}, by_line, objdump)


# --- behavior ---------------------------------------------------------------------------------------------------------


def programs(build):
    """The test programs of a build."""
    folder = os.path.join(build, "env")
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    return [name for name in names if os.path.isfile(os.path.join(folder, name)) and "." not in name]


# A call of a log can take two lines. GCC gives it the number of the first line, and Clang the number of the last line.
LOG_LINE = re.compile(r"(\.pio/libdeps/\S+?\.c):\d+:")


def text_of(build, name):
    """What a test program prints, with paths from the root. The log of a dependency has no line number."""
    path = os.path.join(build, "env", name)
    if not os.path.isfile(path):
        return ["exit: the build does not have it"]
    try:
        done = subprocess.run([path], cwd=build, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=LIMIT_S, check=False)  # fmt: skip
    except subprocess.TimeoutExpired:
        return ["exit: it runs for more than %d s" % LIMIT_S]
    said = LOG_LINE.sub(r"\1:", done.stdout.decode("utf-8", "replace")).replace(matrix.ROOT + os.sep, "").splitlines()
    return said + ["exit %d" % done.returncode]


def check_behavior(one, other, only=None):
    """What is wrong where a test program of two builds prints two texts, or fails in both."""
    names = only or sorted(set(programs(one)) | set(programs(other)))
    with concurrent.futures.ThreadPoolExecutor(max(1, WORKERS // 2)) as pool:
        pairs = list(pool.map(lambda name: (text_of(one, name), text_of(other, name)), names))
    problems = [] if names else ["%s has no test program" % one]
    for name, (left, right) in zip(names, pairs):
        found = verify.first_difference(left, right)
        if found:
            problems.append("%s: the two builds differ\n    %s\n    %s" % (name, found[2], found[3]))
        elif left[-1] != "exit 0":
            problems.append("%s: %s in the two builds" % (name, left[-1]))
    print("behavior  %d test programs, %d lines" % (len(names), sum(len(left) for left, _ in pairs)))
    return problems


# --- the proof --------------------------------------------------------------------------------------------------------

TIMED = """
unsigned protocore_planted(void);
unsigned protocore_planted(void)
{
    return ((unsigned)__TIME__[4] << 16) | ((unsigned)__TIME__[6] << 8) | (unsigned)__TIME__[7];
}
"""
SOURCELESS = '\n__asm__(".globl protocore_planted\\nprotocore_planted:\\n    ret\\n");\n'


def planted(rows, names, defect, folder):
    """The rows with a defect in one source, which goes into a copy. Each build compiles the copy."""
    out = {}
    for name in names:
        source, target, words, where = rows[name][0]
        copy = os.path.join(folder, os.path.basename(source))
        with open(os.path.join(matrix.ROOT, source), encoding="utf-8") as handle:
            text = handle.read()
        with open(copy, "w", encoding="utf-8", newline="\n") as handle:
            handle.write('#line 1 "%s"\n' % os.path.join(matrix.ROOT, source) + text + defect)
        made = os.path.join(folder, name + ".o")
        whole = next(word for word in words if word.endswith("/" + source))
        again = [{target: made, whole: copy}.get(word, word) for word in words]
        out[name] = [(source, made, again[:1] + ["-iquote", os.path.dirname(whole)] + again[1:], where)]
    return out


def prove(rows, whole, out):
    """Each defect that a part does not name."""
    folder = os.path.join(out, "planted")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    blind, count = [], 0

    def expect(what, words, problems):
        nonlocal count
        count += 1
        if not any(re.search(words, one) for one in problems):
            blind.append("%s: no part names it. The parts say: %s" % (what, problems[:2]))

    names = list(rows)
    clean = planted(rows, names, "\n", folder)
    problems = compile_all(clean) + check_objects(clean, Empty(whole), os.path.join(folder, "clean"))
    if problems:
        return 0, ["the copy of a source with no defect: " + problems[0]]
    timed = planted(rows, names, TIMED, folder)
    problems = compile_all(timed)
    timed[FRONT][0][2].insert(1, "-Wno-builtin-macro-redefined")
    timed[FRONT][0][2].insert(2, '-D__TIME__="99:99:99"')
    expect("an object that its IR does not give", r"protocore_planted has other instructions from its IR",
           problems + check_objects(timed, Empty(whole), os.path.join(folder, "timed")))  # fmt: skip
    loose = planted(rows, names, SOURCELESS, folder)
    expect("an instruction that no source line has", r"ret\w* in protocore_planted has no source",
           compile_all(loose) + check_objects(loose, Empty(whole), os.path.join(folder, "loose")))  # fmt: skip
    first = {"": (set(), {})}
    clauses, _ = clauses_in(whole, {row[0] for row in rows[FRONT]})
    for ident, text, functions in clauses:
        expect("%s with no code in one build" % ident, r"^%s: .* has no code in gcc$" % re.escape(ident),
               verify.clause_problems([(ident, text, functions)],
                                      {"gcc": {}, "clang": {functions[0]: [("one", "ret")]}}, first))  # fmt: skip
    return count, blind


CASE = "test/env/http/test_sse/test_sse.c"
PROGRAM = "native_sse"
FIRST_CASE = re.compile(r"^void test_\w+\((?:void)?\)\n\{\n", re.M)
DIFFERS = "#ifdef __clang__\n    TEST_ASSERT_TRUE(0);\n#endif\n"


def prove_behavior(one, other):
    """What the comparison does not name, where one case of one program fails in the build of Clang alone."""
    path = matrix_path(CASE)
    with open(path, encoding="utf-8", newline="") as handle:
        kept = handle.read()
    at = FIRST_CASE.search(kept).end()
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(kept[:at] + DIFFERS + kept[at:])
        for build in (one, other):
            if check_libc.run(["ninja", "-C", build, "env/" + PROGRAM], None) is None:
                return ["%s does not build with a defect in it" % PROGRAM]
        found = check_behavior(one, other, [PROGRAM])
    finally:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(kept)
    named = any(line.startswith(PROGRAM + ": the two builds differ") for line in found)
    return [] if named else ["a case that fails in one build alone has no name in the output"]


class Empty:
    """A matrix with no clause, for a check of one file."""

    def __init__(self, whole):
        self.rows, self.tree, self.register = {}, whole.tree, whole.register


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("part", choices=("objects", "behavior", "prove", "prove-behavior"))
    parser.add_argument("first")
    parser.add_argument("build")
    args = parser.parse_args(argv)
    first, build = os.path.abspath(args.first), os.path.abspath(args.build)
    if args.part == "behavior":
        problems = check_behavior(first, build)
    elif args.part == "prove-behavior":
        problems = prove_behavior(first, build)
    else:
        commands = commands_in(build)
        if not commands:
            raise SystemExit("machine: %s has no source of src/" % build)
        rows = rows_of({path: lines[0] for path, lines in commands.items()}, build, first)
        of_source = {matrix.slashed(path, matrix.ROOT): lines for path, lines in commands.items()}
        whole = read_matrix()
        if args.part == "objects":
            problems = compile_all(rows) or check_objects(rows, whole, first, (of_source, build, first))
        else:
            count, problems = prove(rows, whole, first)
            print("%d defects, %d that no part names" % (count, len(problems)))
    for one in problems[:60]:
        print(one)
    print("%d failures" % len(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
