#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Takes the longest time of each entry of the library on an ESP32-S3 into docs/wcet.tsv.

The program test/performance_benching/worst runs the ops of the benches and the unit tests, and writes the cycles of each
function. This tool writes the sheet of that program, and it reads the lines that the board writes. One image does not
have the memory for each of them. Thus a sheet has the names of its benches and suites, and more logs go into one table.

```
    python -m tools.ci_tooling.trace.board --suites                    the unit test suites that a board can run
    python -m tools.ci_tooling.trace.board --sheet OUT [NAME...]       the sheet of these benches and suites
    python -m tools.ci_tooling.trace.board ELF LOG [ELF LOG...] --write read the logs, and write the table
```
"""

import argparse
import json
import os
import re
import sys
import zlib

from tools.ci_tooling.trace import matrix, measure, wcet

TESTS = os.path.join(matrix.ROOT, "test").replace(os.sep, "/")
BENCHES = TESTS + "/performance_benching"
# A suite with one of these sources or headers needs a part of the host.
HOST_SOURCE = re.compile(r"core_setup|ports/(host|idemip)")
HOST_HEADER = re.compile(
    r'#\s*include\s*[<"](pthread|sched|stdlib|Arduino|flash_mock|protocore_net_host|devices/\w+)\.h[>"]'
)
# A suite that has a source of the library in it cannot be in one image with the library.
HOST_CALL = re.compile(r'\bprotocore_[a-z]+_(host|mock)_\w+\(|\bset_millis\(|^#include "[^"]+\.c"', re.M)
# A function or an object of a test file that another test file can also have.
SHARED = re.compile(r"^(?!static|typedef|extern|return|else|struct\b[^=(]*\{)(?:\w+[ *]+)+(\w+)(?:[(\[;]| = )", re.M)
# The end of a section of the linker file
REGION_END = "    } > dram0_0_seg"
# The number that the board gives for a bench that has no tests.
MHZ, NO_TEST = 240, 0xFFFFFFFF
# A bench compiles the files that it names, and the image compiles the whole library. The library refuses some features
# without these.
ALWAYS = {
    "MAX_CONNS": "4",
    "MAX_SSH_CONNS": "1",
    "PROTOCORE_ENABLE_DEFLATE_RFC1951": "1",
    "PROTOCORE_ENABLE_DNS_RESOLVER": "1",
    "PROTOCORE_ENABLE_TCP_CLIENT": "1",
    "PROTOCORE_ENABLE_WEB_ASSETS": "1",
    # The linker says when an image is too large. The library then does not have to refuse a large pool.
    "PROTOCORE_HAS_BOUNDED_DRAM": "0",
    "PROTOCORE_WORKER_TASK_STACK": "32768",
}
# A setting that one suite needs on the host, or that is wrong for the other suites.
OWN = re.compile(r"-D(UNITY|PROTOCORE_(HAS_|H2_MAX|ENFORCE_|LOG_|BASE64_|TC_MAX|SECURE_ARENA|PLAINTEXT_ARENA))|-I")
# WebDAV and the upload both take the body of a request, and one image has one of them.
ALONE = "-DPROTOCORE_ENABLE_WEBDAV=1"
# The start of the board can put a text of its own in front of the first line.
LINE = re.compile(r"WC (\S+) (\d+) (\d+)\s*$", re.M)


def flags_of(benches):
    """The switches of these benches as NAME=VALUE. Where two benches give one name two numbers, the larger one stays."""
    out = dict(ALWAYS)
    for bench in benches:
        for flag in bench.get("flags", []):
            if OWN.match(flag):
                continue
            name, _, value = flag[2:].partition("=")
            if name in out and out[name].isdigit() and value.isdigit():
                value = str(max(int(out[name]), int(value)))
            out[name] = value or "1"
    return ["%s=%s" % pair for pair in sorted(out.items())]


def files_of(folder):
    """The test files of one suite."""
    names = ["%s/%s/%s" % (TESTS, folder, name) for name in sorted(os.listdir("%s/%s" % (TESTS, folder)))]
    return [name for name in names if name.endswith(".c") and not name.endswith("unity_runner.c")]


def suites():
    """{name: suite} of each unit test suite that needs no part of the host. An environment can have more than one."""
    table = json.loads(matrix.rfc.read(TESTS + "/test_matrix.json"))["envs"]
    out = {}
    for name, suite in table.items():
        source = suite.get("src", []) + table.get(suite.get("base", "").removeprefix("env:"), {}).get("src", [])
        if any(HOST_SOURCE.search(one) for one in source):
            continue
        for at, folder in enumerate(suite.get("tests", [])):
            texts = [matrix.rfc.read(path) for path in files_of(folder)]
            if not any(HOST_HEADER.search(text) or HOST_CALL.search(text) for text in texts):
                out[name if not at else "%s_%d" % (name, at + 1)] = dict(suite, folder=folder)
    return out


def tests_of(text):
    """A line for each test of a file that has no main. A test that the preprocessor can take out has its condition."""
    out, around = [], []
    for line in text.split("\n"):
        word = re.match(r"#\s*(if|ifdef|ifndef|else|elif|endif)\b(.*)", line)
        if word and word.group(1).startswith("if"):
            around.append("#" + word.group(1) + word.group(2))
        elif word and word.group(1) == "else":
            around[-1] += "\n#else"
        elif word and word.group(1) == "endif":
            around.pop()
        test = re.match(r"void (test_\w+)\(void\)", line)
        if test:
            out += around + ["    RUN_TEST(%s);" % test.group(1)] + ["#endif"] * len(around)
    return out


def suite_text(name, files):
    """The source file that runs one suite. Each name that the linker sees gets the name of the suite."""
    texts = [matrix.rfc.read(path) for path in files]
    shared = {one for text in texts for one in SHARED.findall(text)} | {"setUp", "tearDown"}
    lines = [
        "// The suite %s. board.py --sheet writes this file." % name,
        "#include <unity.h>",
        '#include "worst_suite.h"',
    ]
    lines += ["#undef RUN_TEST", "#undef UNITY_BEGIN", "#undef UNITY_END"]
    lines += ["#define RUN_TEST(test_) worst_test(test_, setUp, tearDown)"]
    lines += ["#define UNITY_BEGIN() ((void)0)", "#define UNITY_END() 0"]
    lines += ["#define %s %s_in_%s" % (one, one, name) for one in sorted(shared)]
    lines += ['#include "%s"' % path for path in files]
    runs = ["    (void)main();"] if "main" in shared else [line for text in texts for line in tests_of(text)]
    return "\n".join(lines + ["void worst_run_%s(void);" % name, "void worst_run_%s(void)" % name, "{", *runs, "}", ""])


def overlay_text(names):
    """The linker script that gives the arrays of all suites one place. One suite runs at a time, and it starts with zeros."""
    lines = ["/* The arrays of the suites. board.py --sheet writes this file. */", "SECTIONS", "{"]
    lines += [
        "    .worst_first (NOLOAD) : ALIGN(16)",
        "    {",
        "        _worst_shared_start = ABSOLUTE(.);",
        "        . = . + 16;",
    ]
    lines += [REGION_END, "    _worst_shared_end = _worst_shared_start + 16;"]
    for at, name in enumerate(names):
        lines += ["    .worst_%d _worst_shared_start (NOLOAD) :" % at, "    {"]
        lines += ["        *suite_%s.c.obj(.bss .bss.* COMMON)" % name, "        . = ALIGN(16);", REGION_END]
        lines += ["    _worst_shared_end = MAX(_worst_shared_end, ADDR(.worst_%d) + SIZEOF(.worst_%d));" % (at, at)]
    lines += ["    .worst_last _worst_shared_end (NOLOAD) :", "    {", "        . = . + 16;", REGION_END]
    return "\n".join(lines + ["}", "INSERT BEFORE .dram0.bss;", ""])


def sheet(out, names):
    """Writes worst.cmake, worst_list.h and a file for each suite."""
    table = json.loads(matrix.rfc.read(BENCHES + "/bench_matrix.json"))["envs"]
    names = names or sorted(name for name in table if ALONE not in table[name].get("flags", []))
    table.update(suites())
    os.makedirs(out, exist_ok=True)
    texts, sources = {}, []
    for name in names:
        if "path" in table[name]:
            sources.append("%s/%s/main/main.c" % (BENCHES, table[name]["path"]))
        else:
            texts["suite_%s.c" % name] = suite_text(name, files_of(table[name]["folder"]))
            sources.append("%s/suite_%s.c" % (os.path.abspath(out).replace(os.sep, "/"), name))
    # Each sheet has the switches of all. Thus a new sheet does not compile the library again.
    alone = [table[name] for name in names if ALONE in table[name].get("flags", [])]
    if alone and len(alone) != len(names):
        raise SystemExit("a bench with %s needs a sheet with no other bench" % ALONE)
    every = alone or [one for one in table.values() if ALONE not in one.get("flags", [])]
    parts = (
        ("WORST_FLAGS", flags_of(every)),
        ("WORST_SOURCES", sources),
        ("WORST_NAMES", names),
    )
    cmake = "".join("set(%s\n%s)\n" % (name, "".join('    "%s"\n' % one for one in rows)) for name, rows in parts)
    head = [
        "// The benches of one image. board.py --sheet writes this file.",
        "#ifndef WORST_LIST_H",
        "#define WORST_LIST_H",
    ]
    head += ["void worst_run_%s(void);" % name for name in names]
    head += ["#define WORST_BENCHES %du" % len(names)]
    head += [
        "#define WORST_SHEET 0x%08xu // the names of this sheet as one number" % zlib.crc32(" ".join(names).encode())
    ]
    head += ["static const struct", "{", "    const char *name;", "    void (*run)(void);", "} worst_list[] = {"]
    head += ['    {"%s", worst_run_%s},' % (name, name) for name in names] + ["};", "#endif // WORST_LIST_H", ""]
    texts["worst_shared.ld"] = overlay_text([name for name in names if "path" not in table[name]])
    texts.update({"worst.cmake": cmake, "worst_list.h": "\n".join(head)})
    for name, text in texts.items():
        path = os.path.join(out, name)
        # A file that is the same keeps its time, and the build does not compile it again.
        if not os.path.isfile(path) or matrix.rfc.read(path) != text:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
    return names


def times_of_log(names, text):
    """({function: (cycles, bench)}, the benches that ended, what is wrong) of the lines of one board."""
    found, ended, bad, bench, rows, proofs = {}, [], [], "", {}, []
    for word, first, second in LINE.findall(text):
        if word == "f":
            rows[int(first)] = max(int(second), rows.get(int(first), 0))
        elif word == "end":
            ended.append(bench)
            if len(rows) != int(first) or int(second):
                bad.append("%s: %d functions of %d came, and %s had no row" % (bench, len(rows), int(first), second))
            for place, cycles in rows.items():
                name = names.get(place)
                if name and cycles >= found.get(name, (0, ""))[0]:
                    found[name] = (cycles, bench)
        elif word == "proof":
            proofs.append(int(second) <= int(first) <= int(second) * 1.1)
            bad += [] if proofs[-1] else ["the board measures %s cycles for a wait of %s" % (first, second)]
        elif word == "stopped":
            bad.append("%s: it stopped the board%s" % (bench, "" if int(second) == NO_TEST else " in test %s" % second))
        elif word == "failed":
            bad.append("%s: test %s did not pass in run %s" % (bench, first, second))
        elif word == "tests":
            bad += ["%s: %s of %s tests did not pass" % (bench, second, first)] if int(second) else []
        elif word != "done":
            bench, rows = word, {}
    proved = bool(proofs) and all(proofs)
    return found if proved else {}, ended, bad if proved else bad + ["the board did not prove its clock"]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("words", nargs="*", help="benches after --sheet, or pairs of a program and its log")
    parser.add_argument("--sheet", metavar="OUT")
    parser.add_argument("--suites", action="store_true")
    parser.add_argument("--nm", default="nm", help="the nm of the board")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    if args.suites:
        print("\n".join(suites()))
        return 0
    if args.sheet:
        print("%d benches" % len(sheet(args.sheet, args.words)))
        return 0
    if not args.words or len(args.words) % 2:
        parser.error("give each program with its log")
    worst, ended, bad = {}, [], []
    for program, log in zip(args.words[::2], args.words[1::2]):
        found, some, wrong = times_of_log(measure.names_of(program, args.nm), matrix.rfc.read(log))
        ended += some
        bad += wrong
        for name, one in found.items():
            worst[name] = max(one, worst.get(name, (0, "")))
    print("\n".join(bad))
    table = matrix.rfc.read(wcet.TABLE)
    entries = [line.split("\t")[0].rpartition(":")[2] for line in table.split("\n")[1:] if line]
    times = {name: "%s in %s" % (measure.shown(took * 1000 / MHZ, 0), where) for name, (took, where) in worst.items()}
    print(
        "%d benches. %d of %d entries have a time"
        % (len(set(ended)), sum(name in times for name in entries), len(entries))
    )
    if args.write:
        with open(wcet.TABLE, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(wcet.with_times(table, times, wcet.BOARD_TIMES))
    return 0 if worst else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
