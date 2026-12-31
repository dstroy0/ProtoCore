#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The most stack that each entry of the library can use, from the call graph of its compiler.

GCC writes the frame of each function and the calls between them. This tool adds the frames on the deepest way through
each entry. The table docs/stack.tsv has one row for each entry:

  - the octets of the deepest way, with MMgr and idemIP in it.
  - for each pointer that the way can call, the octets in front of that call. The stack behind it is of the function
    that the application or the port gives. A pointer has its name from the source, as in docs/wcet.tsv.

These rules have no exception:

  - A function that calls itself, by any way, needs a line in stack.txt with the most times that it is on the stack.
  - The compiler knows the frame of each function. No frame has a size that a variable gives.
  - The library calls no function that is not in it, but for the lines of [outside]. A function that another port
    defines, or the board of the tests, is in the library.
  - No entry is over the limit of stack.txt.

The numbers are for GCC at -Os on a machine with pointers of 8 octets. A 32-bit machine has shorter pointers.

```
    python -m tools.ci_tooling.trace.stack BUILD --check     the gate, on the sources of the host build
    python -m tools.ci_tooling.trace.stack BUILD --write     write docs/stack.tsv again
    python -m tools.ci_tooling.trace.stack BUILD --way NAME  the functions on the deepest way through an entry
```
"""

import argparse
import collections
import os
import re
import sys

from tools.ci_tooling.trace import matrix, wcet

REGISTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stack.txt")
TABLE = os.path.join(matrix.ROOT, "docs", "stack.tsv")
HEAD = "entry\toctets of stack\tin front of a pointer"
PARTS = ("limit", "circle", "outside")
SOURCES = ("src/", "deps/")
# With identical functions in one place, a call has the name of the other one.
OPTIONS = ("-Os", "-fno-ipa-icf", "-fcallgraph-info=su")

NODE = re.compile(r'node: \{ title: "([^"]+)" label: "([^"]*)"')
EDGE = re.compile(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"(?: label: "([^"]*?):(\d+):\d+")?')
FRAME = re.compile(r"(\d{1,9}) bytes \(([^)]{1,99})\)")
COPY = re.compile(r"\.(?:constprop|isra|part|cold)(?:\.\d+)?")
POINTER = "__indirect_call"


def read_register(text):
    """{part: {name: (value, reason)}}"""
    values, part = {one: {} for one in PARTS}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if re.fullmatch(r"\[\w+\]", line):
            part = line[1:-1]
            if part not in PARTS:
                raise SystemExit(f"stack.txt has no part {line}")
            continue
        words = line.split(" ", 1 if part == "outside" else 2)
        if part is None or len(words) < (2 if part == "outside" else 3) or words[0] in values[part]:
            raise SystemExit(f"stack.txt: {line} has no value, no reason or no part, or it is there two times")
        values[part][words[0]] = ("", words[1]) if part == "outside" else (words[1], words[2])
    if len(values["limit"]) != 1:
        raise SystemExit("stack.txt needs one line in [limit]")
    return values


def number_of(value, sources):
    """The number of a value of the register. NAME=NUMBER must be the default of that macro in src/config, and a + can
    stand behind it with a number to add."""
    name, _, number = value.rpartition("=")
    number, _, more = number.partition("+")
    if not (number + (more or "0")).isdigit():
        raise SystemExit(f"stack.txt: {value} is no number")
    if name and not any(re.search(rf"^#define {re.escape(name)} {number}[uU]?\b", text, re.M) for text in sources):
        raise SystemExit(f"stack.txt: no file of src/config gives {name} the value {number}")
    return int(number) + int(more or 0)


class Graph:
    """The frames of the functions, and the calls between them."""

    def __init__(self, pointer):
        self.pointer = pointer
        self.size, self.loose = {}, []
        self.calls, self.through = collections.defaultdict(set), collections.defaultdict(set)

    def read(self, text, root):
        """One file of the compiler. The path of a static function starts at the root of the tree."""

        def named(title):
            return title.replace(root.rstrip("/") + "/", "")

        for title, label in NODE.findall(text):
            found = FRAME.search(label)
            if found:
                self.size[named(title)] = int(found.group(1))
                if found.group(2) not in ("static", "dynamic,bounded"):
                    self.loose.append(named(title))
        for one, other, path, line in EDGE.findall(text):
            if other == POINTER:
                self.through[named(one)].add(self.pointer((named(path), int(line or 0))))
            else:
                self.calls[named(one)].add(named(other))

    def joined(self):
        """Give a call to a function the copy that the compiler made of it, where the function itself is not there."""
        copies = collections.defaultdict(set)
        for title in self.size:
            copies[COPY.sub("", title)].add(title)
        for one, others in self.calls.items():
            for other in [other for other in others if other not in self.size and COPY.sub("", other) in copies]:
                others.discard(other)
                others |= copies[COPY.sub("", other)]

    def outside(self):
        """The functions that the library calls and does not have."""
        return {other for others in self.calls.values() for other in others if other not in self.size}

    def groups(self):
        """The functions in the order of their calls, the called ones first. A group with a circle is one entry."""
        order, low, held, on, out = {}, {}, [], set(), []
        for start in sorted(self.size):
            if start in order:
                continue
            ahead = [(start, iter(sorted(self.calls.get(start, ()))))]
            order[start] = low[start] = len(order)
            held.append(start)
            on.add(start)
            while ahead:
                one, left = ahead[-1]
                following = next(left, None)
                if following is None:
                    ahead.pop()
                    if ahead:
                        low[ahead[-1][0]] = min(low[ahead[-1][0]], low[one])
                    if low[one] == order[one]:
                        at = held.index(one)
                        out.append(held[at:])
                        on -= set(held[at:])
                        del held[at:]
                elif following not in self.size:
                    continue
                elif following not in order:
                    order[following] = low[following] = len(order)
                    held.append(following)
                    on.add(following)
                    ahead.append((following, iter(sorted(self.calls.get(following, ())))))
                elif following in on:
                    low[one] = min(low[one], order[following])
        return out

    def circles(self):
        return [group for group in self.groups() if len(group) > 1 or group[0] in self.calls.get(group[0], ())]


class Depths:
    """The deepest way through each function."""

    def __init__(self, graph, turns):
        self.graph = graph
        # {function: {"" or the name of a pointer: (octets, the next function)}}
        self.of = {}
        for group in graph.groups():
            own = sum(graph.size[one] for one in group)
            own *= max([turns[one] for one in group if one in turns], default=1)
            best = {"": (own, None)}
            for one in group:
                for pointer in graph.through.get(one, ()):
                    best.setdefault(pointer, (own, None))
                for other in graph.calls.get(one, ()):
                    if other not in group and other in self.of:
                        for pointer, (octets, _) in self.of[other].items():
                            if own + octets > best.get(pointer, (0, None))[0]:
                                best[pointer] = (own + octets, other)
            for one in group:
                self.of[one] = best

    def way(self, one):
        """[(function, its frame)] on the deepest way."""
        out = []
        while one is not None:
            out.append((one, self.graph.size[one]))
            one = self.of[one][""][1]
        return out


def defined(root, folders=("src", "test/core_setup")):
    """Each function that a source of the library or of the test board defines."""
    out = set()
    for folder in folders:
        for at, _, names in os.walk(os.path.join(root, *folder.split("/"))):
            for name in names:
                if name.endswith((".c", ".h", ".cpp")):
                    text = wcet.HIDDEN.sub(" ", matrix.rfc.read(os.path.join(at, name)))
                    out |= set(re.findall(r"^[A-Za-z_][^;={}()]*?\b(\w+)\([^;{}]*\)\s*\{", text, re.M))
    return out


def entry_title(path, name, size):
    """The title that the compiler gives to an entry: its name, or its path too where it is static."""
    return name if name in size else f"{path}:{name}"


def rows_of(depths, entries):
    """[(PATH:FUNCTION, octets, the text for its pointers)]"""
    rows = []
    for name, path in entries.items():
        title = entry_title(path, name, depths.graph.size)
        if title not in depths.of:
            continue
        found = depths.of[title]
        text = "; ".join(f"{pointer} {found[pointer][0]}" for pointer in sorted(found) if pointer)
        rows.append((f"{path}:{name}", found[""][0], text or "none"))
    return sorted(rows)


def table_text(rows):
    return "\n".join([HEAD] + ["\t".join(map(str, row)) for row in rows]) + "\n"


def problems_of(graph, known, register, turns, rows, table):
    """What is wrong with the program, with the register, and with the table."""
    out = []
    circles = graph.circles()
    for group in circles:
        if not any(one in turns for one in group):
            out.append("a function calls itself, and [circle] has no line for it: " + " > ".join(sorted(group)))
    inside = {one for group in circles for one in group}
    out += [f"[circle] {one}: it does not call itself, and its line must go" for one in sorted(set(turns) - inside)]
    out += [f"{one}: a variable gives the size of its frame" for one in sorted(graph.loose)]
    outside = graph.outside() - known
    listed = set(register["outside"])
    out += [f"{one}: the library calls it and does not have it" for one in sorted(outside - listed)]
    out += [f"[outside] {one}: no function calls it, and its line must go" for one in sorted(listed - outside)]
    limit = int(next(iter(register["limit"].values()))[0])
    for name, octets, _ in rows:
        if octets > limit:
            out.append(f"{name}: {octets} octets of stack, and the limit is {limit}")
    before = {}
    for line in table.splitlines()[1:]:
        name, _, rest = line.partition("\t")
        before[name] = rest
    after = {name: f"{octets}\t{text}" for name, octets, text in rows}
    for name in sorted(set(before) | set(after)):
        if before.get(name) != after.get(name):
            out.append(f"{name}: docs/stack.tsv has {before.get(name)!r}, and the program has {after.get(name)!r}")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build", metavar="BUILD", help="a build folder of test/ for Ninja")
    parser.add_argument("--check", action="store_true", help="fail on each broken rule, and on a table that differs")
    parser.add_argument("--write", action="store_true", help="write docs/stack.tsv")
    parser.add_argument("--way", metavar="NAME", help="print the deepest way through one entry")
    args = parser.parse_args(argv)

    matrix.set_for_this_tree()
    build = os.path.abspath(args.build)
    out = os.path.join(os.path.dirname(build), "stack")
    objects, _, wrong = wcet.host_objects(build, out, SOURCES, (), OPTIONS)
    if wrong:
        raise SystemExit("\n".join(wrong))
    sources = wcet.Sources(matrix.ROOT)
    graph = Graph(sources.pointer)
    for target in sorted(objects.values()):
        with open(target[:-2] + ".ci", encoding="utf-8") as handle:
            graph.read(handle.read(), matrix.ROOT.replace(os.sep, "/"))
    graph.joined()

    register = read_register(matrix.rfc.read(REGISTER))
    folder = os.path.join(matrix.ROOT, "src", "config")
    config = [matrix.rfc.read(os.path.join(at, one)) for at, _, names in os.walk(folder) for one in names]
    turns = {name: number_of(value, config) for name, (value, _) in register["circle"].items()}
    depths = Depths(graph, turns)
    if args.way:
        for name, octets in depths.way(args.way):
            print(f"{octets:7d}  {name}")
        return 0

    rows = rows_of(depths, wcet.entries_of(sources))
    if args.write:
        with open(TABLE, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(table_text(rows))
    table = matrix.rfc.read(TABLE) if os.path.exists(TABLE) else HEAD + "\n"
    problems = problems_of(graph, defined(matrix.ROOT), register, turns, rows, table)
    deepest = max(rows, key=lambda row: row[1])
    print(
        f"stack     {len(graph.size)} functions, {len(rows)} entries, the deepest has {deepest[1]} octets: {deepest[0]}"
    )
    for line in problems:
        print(line)
    print(f"{len(problems)} problems")
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main())
