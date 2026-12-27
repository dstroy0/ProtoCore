#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Takes the longest time of each entry of the library on an ESP32-S3 into docs/wcet.tsv.

The program test/performance_benching/worst runs the ops of the benches, and writes the cycles of each function. This tool
writes the sheet of that program, and it reads the lines that the board writes. One image does not have the memory for
each bench. Thus a sheet has the name of its benches, and more logs go into one table.

```
    python -m tools.ci_tooling.trace.board --sheet OUT [BENCH...]      the sheet of these benches, or of all
    python -m tools.ci_tooling.trace.board ELF LOG [ELF LOG...] --write read the logs, and write the table
```
"""

import argparse
import json
import os
import re
import sys

from tools.ci_tooling.trace import matrix, measure, wcet

BENCHES = os.path.join(matrix.ROOT, "test", "performance_benching")
MHZ = 240
# A bench compiles the files that it names, and the image compiles the whole library. The library refuses some features
# without these.
ALWAYS = {
    "MAX_CONNS": "4",
    "PROTOCORE_ENABLE_DEFLATE_RFC1951": "1",
    "PROTOCORE_ENABLE_DNS_RESOLVER": "1",
    "PROTOCORE_ENABLE_TCP_CLIENT": "1",
    "PROTOCORE_ENABLE_WEB_ASSETS": "1",
}
# The start of the board can put a text of its own in front of the first line.
LINE = re.compile(r"WC (\S+) (\d+) (\d+)\s*$", re.M)


def flags_of(benches):
    """The switches of these benches as NAME=VALUE. Where two benches give one name two numbers, the larger one stays."""
    out = dict(ALWAYS)
    for bench in benches:
        for flag in bench["flags"]:
            name, _, value = flag[2:].partition("=")
            if name in out and out[name].isdigit() and value.isdigit():
                value = str(max(int(out[name]), int(value)))
            out[name] = value or "1"
    return ["%s=%s" % pair for pair in sorted(out.items())]


def sheet(out, names):
    """Writes worst.cmake and worst_list.h of these benches."""
    table = json.loads(matrix.rfc.read(os.path.join(BENCHES, "bench_matrix.json")))["envs"]
    names = names or sorted(table)
    sources = ["%s/%s/main/main.c" % (BENCHES.replace("\\", "/"), table[name]["path"]) for name in names]
    parts = (
        ("WORST_FLAGS", flags_of([table[name] for name in names])),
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
    head += ["static const struct", "{", "    const char *name;", "    void (*run)(void);", "} worst_list[] = {"]
    head += ['    {"%s", worst_run_%s},' % (name, name) for name in names] + ["};", "#endif // WORST_LIST_H", ""]
    os.makedirs(out, exist_ok=True)
    for name, text in (("worst.cmake", cmake), ("worst_list.h", "\n".join(head))):
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return names


def times_of_log(names, text):
    """({function: (cycles, bench)}, the benches that ended, what is wrong) of the lines of one board."""
    found, ended, bad, bench, rows, proved = {}, [], [], "", {}, False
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
            proved = int(second) <= int(first) <= int(second) * 1.1
            bad += [] if proved else ["the board measures %s cycles for a wait of %s" % (first, second)]
        elif word == "stopped":
            bad.append("%s: it stopped the board" % bench)
        elif word != "done":
            bench, rows = word, {}
    return found if proved else {}, ended, bad if proved else bad + ["the board did not prove its clock"]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("words", nargs="*", help="benches after --sheet, or pairs of a program and its log")
    parser.add_argument("--sheet", metavar="OUT")
    parser.add_argument("--nm", default="nm", help="the nm of the board")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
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
