#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The worst case of the time of each entry of the library, as a formula, from its machine code.

A formula has the instructions on the longest way through an entry. Each loop is in it by the macro that bounds the loop.
Each function that the entry calls is in it by its name. Such a function is an entry of the library, a function of MMgr
or idemIP, or a callback of the application. The page docs/wcet.md says how to read a formula.
The table docs/wcet.tsv has one row for each entry.

The ceiling of a loop is in the source where the loop counts from a start to a limit, such as
`for (i = 0; i < MAX_CONNS; i++)`. The limit is a macro, or the name of a length that the caller gives. Each other loop
needs a line in tools/ci_tooling/trace/ceilings.txt:

```
[loop]   PATH:FUNCTION:N CEILING REASON    the Nth loop of a function, and the most times that its body runs. A
                                           ceiling NAME=EXPRESSION has the name in a formula, and turns.py
                                           computes the expression in front of the loop
[wait]   PATH:FUNCTION:N LIMIT REASON      a loop that ends at a limit of the one monotonic clock, in milliseconds
[class]  PATH:FUNCTION CLASS               what bounds the loops of a function whose ceiling is a length by name
[open]   PATH:FUNCTION                     an entry with no formula yet. --write writes this list
```

```
    python -m tools.ci_tooling.trace.wcet BUILD --check          the gate, on the objects of the host build
    python -m tools.ci_tooling.trace.wcet BUILD --write          write docs/wcet.tsv and the list [open] again
    python -m tools.ci_tooling.trace.wcet BUILD --missing NAME   what an entry needs before it has a formula
    python -m tools.ci_tooling.trace.wcet BUILD --prove          compile functions with a known answer, and compare
    python -m tools.ci_tooling.trace.wcet ELF --board TOOL       the same for a program of a board
```
"""

import argparse
import bisect
import collections
import concurrent.futures
import contextlib
import functools
import os
import re
import subprocess
import sys

from tools.ci_tooling.check import check_libc
from tools.ci_tooling.trace import machine, matrix

tracecode = machine.verify.tracecode
REGISTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ceilings.txt")
TABLE = os.path.join(matrix.ROOT, "docs", "wcet.tsv")
PAGE = os.path.join(matrix.ROOT, "docs", "wcet.md")
REGION = re.compile(r"(<!-- BEGIN GENERATED WCET -->\n).*?(<!-- END GENERATED WCET -->)", re.S)
PARTS = ("loop", "wait", "class", "open")
# What bounds a loop. A tool sees a macro, a number and a clock in the ceiling, and [class] has the others.
CLASSES = ("define", "constant", "clock", "table", "packet", "config", "caller", "rows")
# The table has the counts of one compiler. Another version gives other counts.
COMPILER = "gcc-13"
# The code that gets a formula. MMgr and idemIP stand in a formula by the name of the function.
OURS = ("src/", "deps/arith/")
BOARD = "test/core_setup/"
PLACES = ("src/", "deps/", BOARD)
# With these the code of a function stays in one piece, and a switch is a line of compares. Each loop of the source is a
# loop of the program. Without them a loop of a few turns becomes a line of code, and its ceiling goes from the formula.
# Each function stays a function. Thus the board functions of the host, which are inline, are a call and not library code.
PLAIN = [
    "-fno-inline",
    "-fno-ipa-cp",
    "-fno-ipa-sra",
    "-fno-partial-inlining",
    "-fno-stack-clash-protection",
    "-fno-reorder-blocks-and-partition",
    "-fno-jump-tables",
    "-fno-unroll-loops",
    "-fno-peel-loops",
    "-fno-tree-vectorize",
    "-fno-tree-loop-distribute-patterns",
    "--param=max-completely-peel-times=0",
    "--param=max-completely-peeled-insns=0",
]
WORK, WAIT = "", "ms"

# @c kind is step, branch, jump, call, end, turn or lost. @c to is an address, and @c name is a function.
Step = collections.namedtuple("Step", "at kind to name place")
Body = collections.namedtuple("Body", "name unit steps")


class Missing(Exception):
    """Why an entry has no formula."""


# --- formulas ---------------------------------------------------------------------------------------------------------


class Cost(dict):
    """A sum of terms. A key is (what, ceilings): "" for instructions, "ms" for a wait, or the name of a function, times
    each ceiling of the tuple. The value is the count."""

    def plus(self, other):
        out = Cost(self)
        for key, count in other.items():
            out[key] = out.get(key, 0) + count
        return out

    def times(self, ceiling):
        """The cost of @p ceiling turns, where the ceiling is a number or a name."""
        if isinstance(ceiling, int):
            return Cost({key: count * ceiling for key, count in self.items() if ceiling})
        return Cost({(what, tuple(sorted(names + (ceiling,)))): count for (what, names), count in self.items()})

    def shown(self):
        """The formula as text, with the instructions first."""
        rows = []
        for (what, names), count in sorted(
            self.items(), key=lambda one: (one[0][0] != WORK, one[0][0] == WAIT, one[0][0], one[0][1])
        ):
            parts = ([str(count)] if count != 1 or (not names and what in (WORK, WAIT)) else []) + list(names)
            rows.append("*".join(parts + ([what] if what != WORK else [])))
        return " + ".join(rows) or "0"


def most(costs):
    """The most of each term. No count is below zero. Thus the sum is over each of the costs, whatever the ceilings are."""
    out = Cost()
    for cost in costs:
        for key, count in cost.items():
            out[key] = max(out.get(key, 0), count)
    return out


# --- the longest way through one function -----------------------------------------------------------------------------


def blocks_of(body):
    """({block: (cost of its own steps, calls, places, last step)}, {block: the ones behind it}, the first block)."""
    steps = body.steps
    starts, order = {steps[0].at}, [step.at for step in steps]
    known = set(order)
    for index, step in enumerate(steps):
        if step.kind in ("branch", "jump", "turn") and step.to in known:
            starts.add(step.to)
        if step.kind != "step" and step.kind != "call" and index + 1 < len(steps):
            starts.add(steps[index + 1].at)
    blocks, edges, first = {}, {}, None
    for index, step in enumerate(steps):
        if step.at in starts:
            first = step.at
            blocks[first], edges[first] = [], set()
        blocks[first].append(step)
        following = steps[index + 1].at if index + 1 < len(steps) else None
        ends = step.kind not in ("step", "call") or following in starts
        if not ends:
            continue
        if step.kind in ("branch", "jump", "turn") and step.to in known:
            edges[first].add(step.to)
        if step.kind in ("step", "call", "branch", "turn") and following is not None:
            edges[first].add(following)
    return blocks, edges, steps[0].at


def groups_of(nodes, edges):
    """The strongly connected groups of @p nodes, each group behind the ones that it can reach."""
    index, low, stack, on, out = {}, {}, [], set(), []
    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(sorted(edges[root] & nodes)))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on.add(root)
        while work:
            node, ahead = work[-1]
            following = next(ahead, None)
            if following is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group = set()
                    while node not in group:
                        group.add(stack.pop())
                    on -= group
                    out.append(group)
            elif following not in index:
                index[following] = low[following] = len(index)
                stack.append(following)
                on.add(following)
                work.append((following, iter(sorted(edges[following] & nodes))))
            elif following in on:
                low[node] = min(low[node], index[following])
    return out


def longest(nodes, edges, entries, cost, names, turns):
    """(the most that a way through @p nodes costs from any of @p entries, the source loops of the circles in it).

    @p cost gives the cost of a block. @p names gives the source loops of a circle of blocks. It takes the blocks, and the
    loops of the circles inside it. @p turns gives the cost of all turns. It takes the loops and the cost of one turn.
    """
    after, claimed = {}, set()
    for group in groups_of(nodes, edges):
        member = next(iter(group))
        if len(group) == 1 and member not in edges[member]:
            after[member] = cost(member).plus(most(after[one] for one in edges[member] & nodes))
            continue
        heads = {one for one in group if one in entries or any(one in edges[other] for other in nodes - group)}
        heads = heads or {min(group)}
        inside = {one: edges[one] - heads for one in group}
        once, inner = longest(group, inside, heads, cost, names, turns)
        found = names(group, inner)
        claimed |= inner | set(found)
        whole = turns(found, once).times(len(heads))
        beyond = most(after[other] for one in group for other in edges[one] & nodes if other not in group)
        for one in group:
            after[one] = whole.plus(beyond)
    return most(after[one] for one in entries), claimed


# --- the loops of the source ------------------------------------------------------------------------------------------

# The source of the known answers
PLANTED = "src/planted.c"
LOOP = re.compile(r"\b(for|while|do)\b")
NAME = r"[A-Za-z_][\w.>\[\]-]*"
CONSTANT = re.compile(r"^(?:[\s()]*(?:EMBED_SIZEOF|EMBED_ALIGNOF|sizeof)\b.*|[A-Z0-9_xul()\s*/+-]+)$")


def spread(text, mark):
    """The parts of @p text between the marks that are in no parenthesis."""
    out, depth, start, at = [], 0, 0, 0
    while at < len(text):
        depth += (text[at] in "([") - (text[at] in ")]")
        if depth == 0 and text.startswith(mark, at):
            out.append(text[start:at])
            at += len(mark)
            start = at
            continue
        at += 1
    return out + [text[start:]]


def down_from(counter, first, condition, step):
    """The ceiling of a counter that goes down to zero, or None. @p first is its start."""
    limit = re.match(r"^\s*%s\s*(>=|>)\s*0[uU]?\s*$" % counter, condition)
    fall = re.match(r"^(?:%s\s*--|--\s*%s|%s\s*-=\s*(\d+)[uU]?)$" % ((counter,) * 3), step)
    start = re.match(r"^(?:\(\w+\)\s*)?(\(?%s\)?|\d+)[uU]?(?:\s*-\s*(\d+)[uU]?)?$" % NAME, first)
    if not limit or not fall or not start or start.group(1).count("(") != start.group(1).count(")"):
        return None
    below, by = int(start.group(2) or 0), int(fall.group(1) or 1)
    if start.group(1).isdigit():
        top = int(start.group(1)) - below
        return str(top // by + 1 if limit.group(1) == ">=" else (top + by - 1) // by)
    # With no number for the start, each turn takes one or more. A start of n - 1 that goes to 0 is n turns.
    return start.group(1) if below or limit.group(1) == ">" else "(%s + 1)" % start.group(1)


def ceiling_of(head):
    """The ceiling that the head of a `for` states, or None: a counter from a start up to a limit or down to zero."""
    parts = spread(head, ";")
    if len(parts) != 3:
        return None
    start = re.search(r"(%s)\s*=\s*([^=].*)$" % NAME, parts[0].strip())
    if not start:
        return None
    counter, first, step = re.escape(start.group(1)), start.group(2).strip(), parts[2].strip()
    down = down_from(counter, first, parts[1], step)
    if down:
        return down
    # A start below zero has more turns than the limit says.
    if "-" in first:
        return None
    if not re.match(r"^(?:%s\s*\+\+|\+\+\s*%s|%s\s*\+=\s*(?:\d+[uU]?|[A-Z_][A-Z0-9_]*))$" % ((counter,) * 3), step):
        return None
    for condition in spread(parts[1], "&&"):
        limit = re.match(r"^\s*\(*\s*%s\s*(<=|<|!=)\s*(.+?)\s*$" % counter, condition)
        if not limit or "||" in condition:
            continue
        value = limit.group(2)
        value = value[:-1] if value.count(")") > value.count("(") else value
        value = re.sub(r"^\((?:u?int\d*_t|size_t|unsigned|int|embed_[ui]\d+|embed_word|embed_iword)\)\s*", "", value)
        if limit.group(1) == "<=" and not re.match(r"^[1-9]", first):
            value = "(%s + 1)" % value
        if CONSTANT.match(value) or re.match(r"^\(?%s(?: \+ 1)?\)?$" % NAME, value):
            return value
    return None


def close_of(text, at, opening, closing):
    """The place behind the mark that closes the one at @p at."""
    depth = 0
    for index in range(at, len(text)):
        depth += (text[index] == opening) - (text[index] == closing)
        if depth == 0:
            return index + 1
    return len(text)


Spot = collections.namedtuple("Spot", "start body end")
HIDDEN = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)


def spots_in(text):
    """The place of each loop of a source, in its order: its word, its body, and what is behind it."""
    flat = HIDDEN.sub(lambda m: re.sub(r"[^\n]", " " if m.group(0)[0] == "/" else "~", m.group(0)), text)
    out, used = [], set()
    for word in LOOP.finditer(flat):
        if word.start() in used:
            continue
        at = word.end()
        if word.group(1) != "do":
            opened = flat.find("(", at)
            at = close_of(flat, opened, "(", ")") if opened >= 0 else at
        body = re.compile(r"[\s\\]*").match(flat, at).end()
        end = close_of(flat, body, "{", "}") if flat[body : body + 1] == "{" else flat.find(";", body) + 1
        if word.group(1) == "do":
            tail = re.compile(r"[\s\\]*while\b").match(flat, end)
            if tail:
                used.add(tail.end() - len("while"))
                end = close_of(flat, flat.find("(", tail.end()), "(", ")")
        out.append(Spot(word.start(), body, end))
    return out


def loops_in(text):
    """(first line, last line) of each loop of a source, in its order. A loop of a macro is on the lines of the macro."""
    return [(text.count("\n", 0, one.start) + 1, text.count("\n", 0, one.end) + 1) for one in spots_in(text)]


class Sources:
    """The functions and the loops of the sources, by line."""

    def __init__(self, root):
        self.root, self.files, self.lines = root, {}, {}

    def of(self, path):
        if path not in self.files:
            whole = os.path.join(self.root, *path.split("/"))
            text = matrix.rfc.read(whole) if os.path.isfile(whole) else ""
            items = [one for one in tracecode.items(text) if one.kind in ("function", "macro")]
            self.files[path] = (items, loops_in(text), heads_in(text))
        return self.files[path]

    def item(self, path, line):
        return next((one for one in self.of(path)[0] if one.first <= line <= one.last), None)

    def pointer(self, place):
        """The name of a call through a pointer: the member that the line calls, or `pointer` where the line has more."""
        if place is None:
            return "pointer"
        if place[0] not in self.lines:
            self.lines[place[0]] = matrix.rfc.read(os.path.join(self.root, *place[0].split("/"))).split("\n")
        line = self.lines[place[0]][place[1] - 1] if place[1] <= len(self.lines[place[0]]) else ""
        found = set(re.findall(r"(?:->|\.)\s*(\w+)\s*\(", line)) | set(re.findall(r"EMBED_CALL\((\w+\.\w+)", line))
        return "(*%s)" % found.pop() if len(found) == 1 else "pointer"

    def function(self, place):
        """PATH:FUNCTION of a line, or PATH:? where no function has it."""
        path, line = place
        item = self.item(path, line)
        return "%s:%s" % (path, item.name if item else "?")

    def loop(self, place):
        """(PATH:FUNCTION:N, the ceiling in the source, the first and the last line) of the innermost loop of a line."""
        path, line = place
        _, loops, heads = self.of(path)
        around = [one for one in loops if one[0] <= line <= one[1]]
        if not around:
            return None
        inner, item = max(around), self.item(path, line)
        first = item.first if item else 1
        order = [one for one in loops if first <= one[0]].index(inner) + 1
        return "%s:%s:%d" % (path, item.name if item else "?", order), heads[loops.index(inner)], inner

    def names(self, path, function):
        """[(PATH:FUNCTION:N, the ceiling in the source)] of one function."""
        items, loops, heads = self.of(path)
        out = []
        for item in items:
            if item.name == function and not out:
                inside = [at for at, one in enumerate(loops) if item.first <= one[0] <= item.last]
                out = [("%s:%s:%d" % (path, function, order + 1), heads[at]) for order, at in enumerate(inside)]
        return out


def heads_in(text):
    """The ceiling of each loop of loops_in that the source states, or None."""
    flat = tracecode.bare(text)
    out = []
    for first, last in loops_in(text):
        lines = flat.split("\n")
        rest = "\n".join(lines[first - 1 :])
        word = LOOP.search(rest)
        if (
            word
            and word.group(1) == "do"
            and re.search(r"while\s*\(\s*0\s*\)$", "\n".join(lines[first - 1 : last]).rstrip(" ;\\"))
        ):
            out.append("0")
            continue
        opened = rest.find("(", word.end()) if word and word.group(1) == "for" else -1
        out.append(
            ceiling_of(" ".join(rest[opened + 1 : close_of(rest, opened, "(", ")") - 1].split()))
            if opened >= 0
            else None
        )
    return out


def shown(place):
    return "%s:%d" % place if place else "a place with no line"


# --- the formulas of one program --------------------------------------------------------------------------------------


class Costs:
    """The formula of each function of one program."""

    def __init__(self, bodies, sources, register, entries):
        self.bodies, self.sources, self.register, self.entries = bodies, sources, register, entries
        self.known, self.active, self.used = {}, [], collections.defaultdict(dict)

    def find(self, name, unit):
        """The body of a function: the one of the same object first, and then the one with that name in the program."""
        return self.bodies.get((unit, name)) or self.bodies.get(("", name))

    def owners(self, steps, claimed):
        """[(name, ceiling in the source)] of the source loops that a circle of instructions can be.

        Each line gives its innermost loop. A loop that a circle inside this one has goes from the list. The end of an
        inner loop can go to the start of the outer one. A line can thus be of the wrong loop, and the list then keeps the
        outermost loop too. A loop too many makes the formula larger, and never too small."""
        own = {}
        for step in steps:
            found = self.sources.loop(step.place) if step.place else None
            if found:
                own[found[0]] = found[1:]

        def outermost(name):
            path, (first, last) = name.split(":")[0], own[name][1]
            return not any(
                other != name and other.split(":")[0] == path and own[other][1][0] <= first and last <= own[other][1][1]
                for other in own
            )

        left = {name for name in own if name not in claimed}
        if not any(outermost(name) for name in left):
            left |= {name for name in own if outermost(name)}
        return {name: own[name][0] for name in sorted(left)}

    def turns(self, found, once, where):
        """The cost of a loop from the cost of one turn. The start of a loop runs one time more than its body. A wait ends
        in the turn after its limit."""
        if not found:
            raise Missing("a loop that no loop of the source gives, at %s" % shown(where))
        why = []
        for name, stated in found.items():
            wait = self.register["wait"].get(name)
            ceiling = wait or self.register["loop"].get(name, stated or "").partition("=")[0]
            if not ceiling:
                why.append("[loop] " + name)
                continue
            number = int(ceiling.rstrip("uUlL")) if re.fullmatch(r"\d+[uUlL]*", ceiling) else ceiling
            if wait:
                once = once.times(2).plus(Cost({(WAIT, ()): 1}).times(number))
            else:
                once = once.times(number).plus(once)
        if why:
            raise Missing("; ".join(why))
        return once

    def called(self, step, unit):
        """The term for one call. The cost of a static function of the library stands there. A function of the board stands
        there by its name, because each board has its own."""
        if step.name is None:
            return Cost({(self.sources.pointer(step.place), ()): 1})
        body = self.find(step.name, unit)
        if body is None or body.name in self.entries or (body.steps[0].place or ("",))[0].startswith(BOARD):
            return Cost({(re.sub(r"^__(?:wrap|real)_", "", step.name), ()): 1})
        return self.of(step.name, unit)

    def of(self, name, unit=""):
        """The formula of a function. It raises Missing where a part has none."""
        body = self.find(name, unit)
        key = (body.unit, body.name)
        if key in self.known:
            if isinstance(self.known[key], Missing):
                raise self.known[key]
            return self.known[key]
        if key in self.active:
            raise Missing("%s calls itself" % name)
        self.active.append(key)
        try:
            blocks, edges, first = blocks_of(body)
            problems = []

            def kept(work):
                try:
                    return work()
                except Missing as why:
                    problems.append(str(why))
                    return Cost()

            def cost(block):
                whole = Cost({(WORK, ()): len(blocks[block])})
                for step in blocks[block]:
                    if step.kind == "call" or (step.kind == "end" and step.name) or step.kind == "lost":
                        whole = whole.plus(kept(lambda step=step: self.called(step, body.unit)))
                return whole

            def names(group, claimed):
                return self.owners([step for block in group for step in blocks[block]], claimed)

            def turns(found, once):
                return kept(lambda: self.turns(found, once, body.steps[0].place))

            whole, _ = longest(set(blocks), edges, {first}, cost, names, turns)
            if problems:
                raise Missing("; ".join(sorted({part for one in problems for part in one.split("; ")})))
            self.known[key] = whole
        except Missing as why:
            self.known[key] = why
            raise
        finally:
            self.active.pop()
        return whole


# --- the reader of the host -------------------------------------------------------------------------------------------

HEAD = re.compile(r"^([0-9a-f]+) <([^>]+)>:\s*$")
PLACE = re.compile(r"^; ((?:[A-Za-z]:)?/.*):(\d+)(?: \(discriminator \d+\))?\s*$")
CODE = re.compile(r"^\s{0,99}([0-9a-f]{1,16}):\s{1,99}(\S{1,99})(.*)")
RELOC = re.compile(r"^\s*([0-9a-f]+):\s+R_X86_64_(\S+)\s+(\S+?)(?:([+-])(0x[0-9a-f]+))?\s*$")
WHERE = re.compile(r"(?:0x)?([0-9a-f]{1,16})(?:\s{1,9}<([^>+]{1,999})(?:\+0x[0-9a-f]{1,16})?>)?$")
STOPS = ("ud2", "hlt", "int3")


def ours(path, root, parts=OURS):
    """The path of a source from the root, or None where it is in none of @p parts."""
    name = os.path.relpath(os.path.normpath(path), root).replace(os.sep, "/")
    return name if name.startswith(parts) else None


def read_host(objdump, path, unit, root):
    """{(unit, name): Body} of one object of the host."""
    done = subprocess.run([objdump, "-d", "-l", "-r", "--no-show-raw-insn", path], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True)  # fmt: skip
    return parse_host(done.stdout.decode("utf-8", "replace"), unit, root)


def parse_host(text, unit, root):
    """The functions in the output of llvm-objdump for x86-64. The name `run.localalias` is the function `run`: GCC gives
    a function that calls itself a second name for the same address."""
    text = text.replace(".localalias", "")
    rows, starts, section, place = [], {}, "", None
    for line in text.splitlines():
        if line.startswith("Disassembly of section"):
            section = line.split()[-1].rstrip(":")
            continue
        head, spot = HEAD.match(line), PLACE.match(line)
        if head:
            starts.setdefault(section, []).append((int(head.group(1), 16), head.group(2)))
            rows.append(("head", section, head.group(2)))
            place = None
        elif spot:
            name = ours(spot.group(1), root, PLACES)
            place = (name, int(spot.group(2))) if name and spot.group(2) != "0" else place
        elif RELOC.match(line):
            rows.append(("reloc",) + RELOC.match(line).groups())
        elif CODE.match(line):
            at, word, operand = CODE.match(line).groups()
            rows.append(("code", int(at, 16), word, operand.strip(), place))

    starts = {part: sorted(places) for part, places in starts.items()}

    def named(symbol, sign, addend):
        """The function that a relocation names. A static function can have the name of its section and a distance."""
        if symbol not in starts:
            return re.sub(r"@.*$", "", symbol)
        at = (int(addend, 16) if addend else 0) * (-1 if sign == "-" else 1) + 4
        places = starts[symbol]
        return places[bisect.bisect_right(places, (at, "~")) - 1][1]

    out, steps, name = {}, [], None
    for order, row in enumerate(rows):
        if row[0] == "head":
            name, steps = row[2], []
            out[(unit, name)] = Body(name, unit, steps)
        elif row[0] == "code" and name:
            _, at, word, operand, where = row
            following = rows[order + 1] if order + 1 < len(rows) else ("",)
            symbol = named(*following[3:6]) if following[0] == "reloc" else None
            steps.append(host_step(at, word, operand, where, symbol, name))
    return {key: body for key, body in out.items() if body.steps}


def host_step(at, word, operand, place, symbol, name):
    """One instruction. @p symbol is the function of its relocation."""
    word = re.sub(r"^(?:rep|repne|lock|bnd|notrack|data16|cs)\s*", "", word) or word
    goes = WHERE.search(operand)
    inside = goes and goes.group(2) == name
    if word.startswith("ret"):
        return Step(at, "end", None, None, place)
    if word in STOPS:
        return Step(at, "end", None, None, place)
    if word.startswith("call"):
        target = symbol or (goes.group(2) if goes and not operand.startswith("*") else None)
        return Step(at, "call", None, target, place)
    if word.startswith("jmp"):
        if operand.startswith("*"):
            # At the end of a function this is a call through a pointer that does not come back here.
            return Step(at, "lost", None, None, place)
        if inside and not symbol:
            return Step(at, "jump", int(goes.group(1), 16), None, place)
        return Step(at, "end", None, symbol or (goes.group(2) if goes else None), place)
    if word.startswith(("j", "loop")):
        if inside and not symbol:
            return Step(at, "branch", int(goes.group(1), 16), None, place)
        return Step(at, "call", None, symbol or (goes.group(2) if goes else None), place)
    return Step(at, "step", None, None, place)


# --- the reader of the ESP32-S3 ---------------------------------------------------------------------------------------

BOARD_PLACE = re.compile(r"^(\S.*?):(\d+)(?: \(discriminator \d+\))?$")
LITERAL = re.compile(r"^(a\d+), [0-9a-f]+ <[^>]*> \(([0-9a-f]+)(?: <([^>+]+)>)?")


def parse_board(text, root):
    """The functions in the output of the objdump of Xtensa. A loop of the hardware ends with a turn to its start."""
    out, steps, name, place, held, ends = {}, [], None, None, {}, {}
    names = {int(m.group(1), 16): m.group(2) for m in map(HEAD.match, text.splitlines()) if m}
    for line in text.splitlines():
        head = HEAD.match(line)
        if head:
            name, steps, place, held, ends = head.group(2), [], None, {}, {}
            out[("", name)] = Body(name, "", steps)
            continue
        code = CODE.match(line)
        if code and name:
            at, word, operand = int(code.group(1), 16), code.group(2), code.group(3).strip()
            if at in ends:
                steps.append(Step(at - 0.5, "turn", ends.pop(at), None, steps[-1].place))
            steps.append(board_step(at, word, operand, place, held, names, name))
            if word.startswith("loop"):
                ends[int(WHERE.search(operand).group(1), 16)] = None
                pending = int(WHERE.search(operand).group(1), 16)
                held["loop"] = pending
            elif held.get("loop"):
                ends[held.pop("loop")] = at
            continue
        spot = BOARD_PLACE.match(line)
        if spot:
            found = ours_of_board(spot.group(1), root)
            place = (found, int(spot.group(2))) if found else place
    return {key: body for key, body in out.items() if body.steps}


def ours_of_board(path, root):
    """The path of a source from the root. A build can have the library in another folder."""
    flat = path.replace("\\", "/")
    for part in PLACES:
        at = flat.find("/" + part)
        if at >= 0 and os.path.isfile(os.path.join(root, *flat[at + 1 :].split("/"))):
            return flat[at + 1 :]
    return None


def board_step(at, word, operand, place, held, names, name):
    """One instruction. @p held has the address that each register got from a literal."""
    word = word.replace(".n", "")
    literal = LITERAL.match(operand) if word == "l32r" else None
    if literal:
        held[literal.group(1)] = int(literal.group(2), 16)
    elif word not in ("callx0", "callx4", "callx8", "callx12", "jx") and re.match(r"a\d+,", operand):
        if not word.startswith(("s", "b")):
            held.pop(operand.split(",")[0], None)
    goes = WHERE.search(operand)
    if word in ("ret", "retw", "rfe", "rfi", "rfwo", "rfwu", "rfde", "ill", "break"):
        return Step(at, "end", None, None, place)
    if word.startswith("callx"):
        return Step(at, "call", None, names.get(held.get(operand)), place)
    if word.startswith("call"):
        return Step(at, "call", None, goes.group(2) if goes else None, place)
    if word == "jx":
        return Step(at, "lost", None, None, place)
    if word == "j":
        if goes.group(2) == name:
            return Step(at, "jump", int(goes.group(1), 16), None, place)
        return Step(at, "end", None, goes.group(2), place)
    if word.startswith("loop") or word in ("bf", "bt") or (word.startswith("b") and goes and goes.group(2)):
        return Step(at, "branch", int(goes.group(1), 16), None, place)
    return Step(at, "step", None, None, place)


# --- the proof --------------------------------------------------------------------------------------------------------

PLANTED = """
extern int outside(int value);
int planted_line(int a) { return a + 1; }
int planted_loop(const int *row) { int sum = 0; for (int i = 0; i < PLANTED_MAX; i++) { sum += outside(row[i]); } return sum; }
int planted_nest(int n) { int sum = 0; for (int i = 0; i < PLANTED_MAX; i++) { for (int k = 0; k < n; k++) { sum += outside(k); } } return sum; }
int planted_last(int n) { int k = 0; int i = 0; while (i < PLANTED_MAX) { i++; k = 0; while (k < n) { k++; outside(k); } } return i; }
int planted_most(int a) { if (a) { outside(1); outside(2); outside(3); } else { outside(4); } return a; }
int planted_while(int a) { while (outside(a)) { a++; } return a; }
int planted_self(int a) { if (a) { return 1 + planted_self(planted_self(a - 1)); } return 0; }
"""
# The formula of each function, or why it has none.
ANSWERS = (
    ("planted_line", r"^\d+$"),
    ("planted_loop", r"^\d+ \+ \d+\*PLANTED_MAX \+ (?:outside \+ )?PLANTED_MAX\*outside$"),
    ("planted_nest", r"^\d+ \+ .*\bPLANTED_MAX\*n\*outside\b"),
    ("planted_last", r"^\d+ \+ .*\bPLANTED_MAX\*n\*outside\b"),
    ("planted_most", r"^\d+ \+ 3\*outside$"),
    ("planted_while", r"^missing \[loop\] src/planted\.c:planted_while:1$"),
    ("planted_self", r"^missing planted_self calls itself$"),
)


# Each run of a function of PLANTED: its operands, and the value of each ceiling.
RUNS = (
    ("planted_line", (1,), {}),
    ("planted_loop", (None,), {"PLANTED_MAX": 5}),
    ("planted_nest", (7,), {"PLANTED_MAX": 5, "n": 7}),
    ("planted_nest", (0,), {"PLANTED_MAX": 5, "n": 0}),
    ("planted_last", (3,), {"PLANTED_MAX": 5, "n": 3}),
    ("planted_last", (60,), {"PLANTED_MAX": 5, "n": 60}),
    ("planted_most", (1,), {}),
    ("planted_most", (0,), {}),
)
OUTSIDE = "int outside(int value);\nint outside(int value)\n{\n    return value;\n}\n"


def value_of(cost, sizes):
    """The instructions of a formula, with a number for each ceiling."""
    whole = 0
    for (what, names), count in cost.items():
        if what == WORK:
            for name in names:
                count *= sizes[name]
            whole += count
    return whole


def steps_of(library, name, operands, span):
    """The instructions that a run of one function takes, one step of the processor at a time.

    @p span is the first and the last address of the function in the library. The child stops itself, and the parent then
    steps it and reads its instruction pointer. A child that a signal ends gives 0, which no run can take."""
    import ctypes
    import signal

    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.restype = ctypes.c_long
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    called = getattr(ctypes.CDLL(library), name)
    base = ctypes.cast(called, ctypes.c_void_p).value - span[0]
    row = (ctypes.c_int * 64)()
    values = [row if one is None else one for one in operands]
    child = os.fork()
    if child == 0:
        libc.ptrace(0, 0, None, None)
        os.kill(os.getpid(), signal.SIGSTOP)
        called(*values)
        os._exit(0)
    count = 0
    os.waitpid(child, 0)
    while True:
        at = libc.ptrace(3, child, ctypes.c_void_p(16 * 8), None) - base  # PTRACE_PEEKUSER of the instruction pointer
        count += span[0] <= at <= span[1]
        libc.ptrace(9, child, None, None)  # PTRACE_SINGLESTEP
        _, status = os.waitpid(child, 0)
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            return count if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 else 0


def counted(target, costs, root):
    """The runs that take more instructions than the formula says, or that do not run."""
    library, helper = os.path.join(root, "planted.so"), os.path.join(root, "outside.c")
    with open(helper, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(OUTSIDE)
    subprocess.run([COMPILER, "-O2", "-shared", "-fPIC", target, helper, "-o", library], check=True)
    listing = subprocess.run(["nm", "-S", library], stdout=subprocess.PIPE, check=True).stdout.decode()
    spans = {m.group(3): (int(m.group(1), 16), int(m.group(1), 16) + int(m.group(2), 16) - 1)
             for m in re.finditer(r"^([0-9a-f]+) ([0-9a-f]+) T (\w+)$", listing, re.M)}  # fmt: skip
    wrong = []
    for name, operands, sizes in RUNS:
        most_of = value_of(costs.of(name, PLANTED), sizes)
        ran = steps_of(library, name, operands, spans[name])
        print("          %-14s %-28s %4d instructions ran, and the formula says %4d" % (name, operands, ran, most_of))
        if not 0 < ran <= most_of:
            wrong.append("%s%s takes %d instructions, and its formula says %d" % (name, operands, ran, most_of))
    return wrong


def prove(out):
    """The answers that are wrong for the functions of PLANTED, which a person can count."""
    root = os.path.join(out, "planted_wcet")
    os.makedirs(os.path.join(root, "src"), exist_ok=True)
    source = os.path.join(root, "src", "planted.c")
    with open(source, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(PLANTED.replace("{ ", "{\n").replace("; ", ";\n").replace("} ", "}\n"))
    target = os.path.join(root, "planted.o")
    subprocess.run(
        [COMPILER, "-O2", "-g", "-DPLANTED_MAX=5", "-fno-optimize-sibling-calls", "-fno-ipa-cp", "-fno-inline", "-fPIC"]
        + PLAIN
        + ["-c", source, "-o", target],
        check=True,
    )
    bodies = read_host(machine.verify.objdump_name(), target, PLANTED, root)
    bodies.update({("", name): body for (_, name), body in bodies.items()})
    register = {part: {} for part in PARTS}
    register["loop"] = {"src/planted.c:planted_last:1": "PLANTED_MAX", "src/planted.c:planted_last:2": "n"}
    costs = Costs(bodies, Sources(root), register, {})
    wrong = []
    for name, answer in ANSWERS:
        try:
            said = costs.of(name, PLANTED).shown()
        except Missing as why:
            said = "missing %s" % why
        if not re.match(answer, said):
            wrong.append("%s: %s, and the answer is %s" % (name, said, answer))
    return wrong + counted(target, costs, root)


# --- the register -----------------------------------------------------------------------------------------------------


def claim_of(line):
    """(the loop, its ceiling, the reason) of a line. A ceiling that starts with a bracket ends at the bracket of the same depth."""
    name, _, rest = line.partition(" ")
    end = rest.find(" ")
    if re.match(r"(?:\w+=)?\(", rest):
        depth = 0
        for at, letter in enumerate(rest):
            depth += (letter == "(") - (letter == ")")
            if depth == 0 and letter == ")":
                end = at + 1
                break
    if end < 0 or rest[end : end + 1] != " ":
        return name, "", ""
    return name, rest[:end], rest[end + 1 :].strip()


def read_register(text):
    """({part: {name: ceiling}}, {(part, name): reason}, the head)."""
    values = {part: {} for part in PARTS}
    reasons, head, part = {}, [], None
    for line in text.splitlines():
        line = line.strip()
        if re.fullmatch(r"\[\w+\]", line):
            part = line[1:-1]
            if part not in PARTS:
                raise SystemExit("ceilings.txt has no part %s" % line)
        elif not line or line.startswith("#"):
            if part is None:
                head.append(line)
        elif part == "open":
            values[part][line] = ""
        elif part == "class":
            name, _, kind = line.partition(" ")
            if kind not in CLASSES or kind in ("define", "clock") or name in values[part]:
                raise SystemExit("ceilings.txt: [class] %s has no class, or it has two" % line)
            values[part][name] = kind
        else:
            words = claim_of(line)
            if not all(words):
                raise SystemExit("ceilings.txt: [%s] %s has no ceiling or no reason" % (part, line))
            if any(words[0] in values[other] for other in ("loop", "wait")):
                raise SystemExit("ceilings.txt has two ceilings for %s" % words[0])
            values[part][words[0]] = words[1]
            reasons[(part, words[0])] = words[2]
    return values, reasons, head


def register_text(values, reasons, head):
    lines = list(head)
    while lines and not lines[-1]:
        lines.pop()
    for part in PARTS:
        lines += ["", "[%s]" % part]
        for name, ceiling in sorted(values[part].items()):
            words = {"open": (name,), "class": (name, ceiling)}.get(part) or (name, ceiling, reasons[(part, name)])
            lines.append(" ".join(words))
    return "\n".join(lines).lstrip("\n") + "\n"


# --- the program ------------------------------------------------------------------------------------------------------


def host_lines(build, parts=OURS):
    """{path: the line of its compile} with the most features on, for the sources in the folders @p parts.

    The features that the source tests come first. A compile without one of them has no code for it, and the table then
    has no row for an entry behind it."""
    listing = check_libc.run(["ninja", "-C", build, "-t", "commands"], None) or ""
    lines, tested = {}, {}

    def features(path, line):
        """The order of two compiles of one source, which does not depend on the folder of the tree."""
        if path not in tested:
            with open(os.path.join(matrix.ROOT, path), encoding="utf-8") as source:
                tested[path] = set(re.findall(r"\bPROTOCORE_ENABLE_\w+", source.read()))
        on = len(tested[path] & set(re.findall(r"-D(\w+)=1\b", line)))
        return on, len(re.findall(r" -D", line)), line.replace(matrix.ROOT.replace(os.sep, "/"), "")

    for whole, line in check_libc.compiles_in(listing):
        path = ours(whole, matrix.ROOT, tuple(parts))
        if path and (path not in lines or features(path, line) > features(path, lines[path])):
            lines[path] = line
    return lines


def host_rows(build, out, parts=OURS):
    """[(path, object, the words of its compile, the folder of the compile)] for host_lines()."""
    folder = os.path.join(out, "wcet")
    os.makedirs(folder, exist_ok=True)
    rows = []
    for path, line in sorted(host_lines(build, parts).items()):
        target = os.path.join(folder, path.replace("/", "_")[:-2] + ".o")
        rows.append((path, target, machine.words_of(line, target, COMPILER), build))
    return rows


def host_objects(build, out, parts=OURS, first=PLAIN, last=()):
    """({path: object}, {path: the words of its compile}, what does not compile).

    The options @p first stand in front of those of the build, and @p last behind them."""
    rows = host_rows(build, out, parts)
    objects = {path: target for path, target, _, _ in rows}
    compiles = {path: words for path, _, words, _ in rows}
    rows = [(path, target, words[:1] + list(first) + words[1:] + list(last), at) for path, target, words, at in rows]
    return objects, compiles, machine.compile_all({COMPILER: rows})


def default_sizes():
    """The macros of the library that have a default size, which a test build can change."""
    folder = os.path.join(matrix.ROOT, "src", "config", "memory_sizing")
    names = [name for name in sorted(os.listdir(folder)) if name.endswith(".h")] if os.path.isdir(folder) else []
    text = "\n".join(matrix.rfc.read(os.path.join(folder, name)) for name in names)
    return set(re.findall(r"^#ifndef (\w+)$", text, re.M))


def sizes_of(out, sized, job):
    """{ceiling: number} for the ceilings of one source that are a constant there. The compiler gives each number as the
    size of an array. A ceiling that does not compile has a variable in it, and it gets no number."""
    path, words, ceilings = job
    stem = os.path.join(out, "wcet", path.replace("/", "_")[:-2])
    source, target = stem + ".sizes.c", stem + ".sizes.o"
    whole = next(word for word in words if word.endswith("/" + path))
    words = [source if word == whole else word for word in words]
    words = [word for word in words if not (word.startswith("-D") and re.split(r"[D=]", word, maxsplit=2)[1] in sized)]
    left = list(ceilings)
    while left:
        lines = ['#include "%s"' % whole]
        lines += ["char wcet_size_%d[(%s) + 1];" % (order, one) for order, one in enumerate(left)]
        with open(source, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")
        done = subprocess.run(words + ["-O0", "-fno-lto", "-w", "-fmax-errors=0", "-o", target], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, check=False)  # fmt: skip
        if not done.returncode:
            break
        text = done.stdout.decode("utf-8", "replace")
        bad = {int(line) - 2 for line in re.findall(r"%s:(\d+):\d+: error" % re.escape(os.path.basename(source)), text)}
        if not bad:
            return path, {}
        left = [one for order, one in enumerate(left) if order not in bad]
    if not left:
        return path, {}
    listing = subprocess.run(["nm", "-S", target], stdout=subprocess.PIPE, check=True).stdout.decode()
    found = {
        int(m.group(2)): int(m.group(1), 16) - 1
        for m in re.finditer(r" ([0-9a-f]+) \w wcet_size_(\d+)$", listing, re.M)
    }
    return path, {one: found[order] for order, one in enumerate(left) if order in found}


def all_sizes(costs, entries, compiles, out):
    """{path: {ceiling: number}} for the ceilings in the formulas of each source."""
    wanted = collections.defaultdict(set)
    for name, path in entries.items():
        if costs.find(name, path) is not None and path in compiles:
            with contextlib.suppress(Missing):
                for _, ceilings in costs.of(name, path):
                    wanted[path] |= {one for one in ceilings if re.search(r"[A-Z]{2}|sizeof", one)}
    jobs = [(path, compiles[path], sorted(ceilings)) for path, ceilings in sorted(wanted.items()) if ceilings]
    with concurrent.futures.ThreadPoolExecutor(machine.WORKERS) as pool:
        return dict(pool.map(functools.partial(sizes_of, out, default_sizes()), jobs))


def with_sizes(cost, sizes):
    """The instructions and the waits of a formula, with a number for each ceiling that has one."""
    out = Cost()
    for (what, ceilings), count in cost.items():
        if what in (WORK, WAIT):
            left = tuple(one for one in ceilings if one not in sizes)
            for one in ceilings:
                count *= sizes.get(one, 1)
            out[(what, left)] = out.get((what, left), 0) + count
    return out.shown()


def read_one(objdump, root, pair):
    """One object, in a process of its own."""
    return read_host(objdump, pair[1], pair[0], root)


def read_program(objects):
    """The functions of each object, and each name one time for a call from another object."""
    objdump, bodies = machine.verify.objdump_name(), {}
    with concurrent.futures.ProcessPoolExecutor(machine.WORKERS) as pool:
        for found in pool.map(functools.partial(read_one, objdump, matrix.ROOT), sorted(objects.items())):
            for (unit, name), body in found.items():
                bodies[(unit, name)] = body
                bodies.setdefault(("", name), body)
    return bodies


def entries_of(sources):
    """{name: path} of each function of src/ that another source can call."""
    out = {}
    for base, below, names in os.walk(os.path.join(matrix.ROOT, "src")):
        if matrix.slashed(base, matrix.ROOT) == matrix.FORWARDS:
            below[:] = []
            continue
        below.sort()
        for name in sorted(names):
            if name.endswith(".c"):
                path = matrix.slashed(os.path.join(base, name), matrix.ROOT)
                for item in sources.of(path)[0]:
                    if item.kind == "function" and not re.match(r"static\b|EMBED_INLINE\b", item.text):
                        out.setdefault(item.name, path)
    return out


# The size of an object, with one pair of brackets inside at most.
OBJECT_SIZE = re.compile(r"\b(?:EMBED_SIZEOF|sizeof)\((?:[^()]|\([^()]*\))*\)")


def class_of(register, name, ceiling):
    """What bounds the loop @p name, or None where [class] must say it."""
    if name in register["wait"]:
        return "clock"
    said = OBJECT_SIZE.sub("1", re.sub(r"^\w+=(?!=)", "", ceiling))
    if re.search(r"(?<![\w.>])[A-Z][A-Z0-9_]+\b", said):
        return "define"
    if re.fullmatch(r"[\s()\d*/+xXuUlL-]+", said):
        return "constant"
    return register["class"].get(name.rpartition(":")[0])


def all_loops(sources, register):
    """[(PATH:FUNCTION:N, ceiling)] of each loop of src/ that has a ceiling."""
    out = []
    for base, below, names in os.walk(os.path.join(sources.root, "src")):
        below.sort()
        for file in sorted(names):
            path = matrix.slashed(os.path.join(base, file), sources.root)
            if not file.endswith((".c", ".h")) or path.startswith(matrix.FORWARDS + "/"):
                continue
            for function in dict.fromkeys(item.name for item in sources.of(path)[0] if item.kind == "function"):
                for name, stated in sources.names(path, function):
                    ceiling = register["wait"].get(name) or register["loop"].get(name, stated)
                    if ceiling and ceiling != "0":
                        out.append((name, ceiling))
    return out


Row = collections.namedtuple("Row", "entry loops formula sized why")


def circles_of(formulas):
    """{name: why} of each entry whose formula has its own name in it, or gets it through the formulas of other entries."""
    edges = {name: {what for what, _ in cost} & set(formulas) for name, cost in formulas.items()}
    out = {}
    for group in groups_of(set(formulas), edges):
        for name in group:
            if len(group) > 1 or name in edges[name]:
                others = sorted(group - {name})
                out[name] = "%s calls itself%s" % (name, " through " + ", ".join(others) if others else "")
    return out


def rows_of(costs, sources, entries, sizes):
    """One row for each entry that the program has."""
    out, formulas = [], {}
    for name, path in entries.items():
        if costs.find(name, path) is not None:
            with contextlib.suppress(Missing):
                formulas[name] = costs.of(name, path)
    circles = circles_of(formulas)
    for name, path in sorted(entries.items(), key=lambda one: (one[1], one[0])):
        if costs.find(name, path) is None:
            continue
        loops = []
        for loop, stated in sources.names(path, name):
            part = next((one for one in ("wait", "loop") if loop in costs.register[one]), None)
            ceiling = costs.register[part][loop].partition("=")[0] if part else stated or "?"
            kind = class_of(costs.register, loop, costs.register[part][loop] if part else ceiling)
            ceiling += " ms" if part == "wait" else ""
            ceiling += " (%s)" % kind if kind and ceiling != "0" else ""
            loops.append("%s: %s" % (loop.rpartition(":")[2], ceiling))
        try:
            formula, why = costs.of(name, path).shown(), circles.get(name, "")
            sized = with_sizes(costs.of(name, path), sizes.get(path, {}))
            formula, sized = ("", "") if why else (formula, sized)
        except Missing as missing:
            formula, sized, why = "", "", str(missing)
        out.append(Row("%s:%s" % (path, name), "; ".join(loops), formula, sized, why))
    return out


def table_text(rows):
    lines = ["entry\tceiling of each loop\tworst case\tinstructions at the default sizes"]
    lines += [
        "\t".join((row.entry, row.loops or "no loop", row.formula or "open", row.sized or "open")) for row in rows
    ]
    return "\n".join(lines) + "\n"


# The columns of the measured times: measure.py writes the first, and board.py the second. docs/wcet.md names the machines.
TIMES, BOARD_TIMES = "worst time seen", "worst time on an ESP32-S3"


def times_of(table, column=TIMES):
    """{function: time} of one column of measured times."""
    rows = [line.split("\t") for line in table.split("\n") if line]
    if not rows or column not in rows[0]:
        return {}
    at = rows[0].index(column)
    return {row[0].rpartition(":")[2]: row[at] for row in rows[1:] if row[at] != "none"}


def with_times(table, times, column=TIMES):
    """The table with these times in this column. The other column of times stays."""
    every = {one: times_of(table, one) for one in (TIMES, BOARD_TIMES)}
    every[column] = times
    lines = table.rstrip("\n").split("\n")
    count = sum(cell not in every for cell in lines[0].split("\t"))
    out = ["\t".join(lines[0].split("\t")[:count] + list(every))]
    for line in lines[1:]:
        cells = line.split("\t")[:count]
        name = cells[0].rpartition(":")[2]
        out.append("\t".join(cells + [found.get(name, "none") for found in every.values()]))
    return "\n".join(out) + "\n"


def with_times_of(table, before):
    """The table with each time of the table before it."""
    return with_times(with_times(table, times_of(before)), times_of(before, BOARD_TIMES), BOARD_TIMES)


def region_text(rows, values, reasons, loops):
    """The tables of docs/wcet.md: the counts, the classes, each wait, and each entry that calls itself."""
    held = [row for row in rows if row.why]
    selves = sorted({part.split(" ")[0] for row in held for part in row.why.split("; ") if " calls itself" in part})
    lines = ["", "| What | Count |", "| --- | --- |"]
    lines += ["| Entries of the library | %d |" % len(rows), "| With a formula | %d |" % (len(rows) - len(held))]
    lines += [
        "| Open | %d |" % len(held),
        "| Ceilings that a person wrote | %d |" % (len(values["loop"]) + len(values["wait"])),
        "",
    ]
    count = collections.Counter(class_of(values, name, ceiling) for name, ceiling in loops)
    lines += ["| Class of a loop | Loops of `src/` |", "| --- | --- |"]
    lines += ["| `%s` | %d |" % (kind, count[kind]) for kind in CLASSES] + [""]
    lines += ["| Wait | Limit in milliseconds | Reason |", "| --- | --- | --- |"]
    for name, limit in sorted(values["wait"].items()):
        lines.append("| `%s` | `%s` | %s |" % (name.partition("/")[2], limit, reasons[("wait", name)]))
    lines += [
        "",
        (
            "These functions call themselves, and an entry that calls one of them is open: "
            + ", ".join("`%s`" % one for one in selves)
            + "."
            if selves
            else "No function calls itself."
        ),
        "",
    ]
    return "\n".join(lines) + "\n"


def with_region(page, region):
    """The page with this text between its two marks. Prettier sets the width of a table, and a compare goes over it."""
    return REGION.sub(lambda found: found.group(1) + region + found.group(2), page)


def plain(page):
    """A page with no width in its tables."""
    cells = re.sub(r"-{3,}", "---", page).split("|")
    return "|".join(cell.strip(" ") for cell in cells)


def problems_of(rows, values, sources, table, loops):
    """What the register, the table and the program do not agree on."""
    listed, now = set(values["open"]), {row.entry: row.why for row in rows if row.why}
    out = ["%s has no formula: %s" % (entry, now[entry]) for entry in sorted(set(now) - listed)]
    out += [
        "%s has a formula or is not there, and its [open] entry must go" % entry for entry in sorted(listed - set(now))
    ]
    out += ["[class] %s has no class" % name for name, ceiling in loops if not class_of(values, name, ceiling)]
    bare = {part: values[part] if part != "class" else {} for part in PARTS}
    needed = {name.rpartition(":")[0] for name, ceiling in loops if not class_of(bare, name, ceiling)}
    out += [
        "[class] %s has no loop that needs it, and its line must go" % name for name in set(values["class"]) - needed
    ]
    for part in ("loop", "wait"):
        for name in values[part]:
            path, function, _ = name.rsplit(":", 2)
            stated = dict(sources.names(path, function))
            if name not in stated:
                out.append("[%s] %s is not in the source, and its line must go" % (part, name))
            elif stated[name] is not None and part == "loop":
                out.append("[loop] %s states its ceiling %s, and its line must go" % (name, stated[name]))
    if with_times_of(table_text(rows), table) != table:
        out.append("docs/wcet.tsv is not the table of this program: run --write")
    return out


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("program", help="a build of test/ with Ninja, or the program of a board")
    parser.add_argument("--out", default="build")
    parser.add_argument("--board", metavar="TOOL", help="the objdump of the board")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--prove", action="store_true")
    parser.add_argument("--missing", metavar="NAME")
    args = parser.parse_args(argv)
    if args.prove:
        wrong = prove(os.path.abspath(args.out))
        print("\n".join(wrong + ["%d answers and runs, %d wrong" % (len(ANSWERS) + len(RUNS), len(wrong))]))
        return 1 if wrong else 0
    values, reasons, head = read_register(matrix.rfc.read(REGISTER) if os.path.isfile(REGISTER) else "")
    sources = Sources(matrix.ROOT)
    entries = entries_of(sources)
    if args.board:
        done = subprocess.run(
            [args.board, "-d", "-l", "--no-show-raw-insn", args.program], stdout=subprocess.PIPE, check=True
        )
        bodies, compiles = parse_board(done.stdout.decode("utf-8", "replace"), matrix.ROOT), {}
    else:
        objects, compiles, bad = host_objects(os.path.abspath(args.program), os.path.abspath(args.out))
        if bad or not objects:
            print("\n".join(bad[:20] or ["wcet: %s has no source of the library" % args.program]))
            return 1
        bodies = read_program(objects)
    costs = Costs(bodies, sources, values, entries)
    sizes = all_sizes(costs, entries, compiles, os.path.abspath(args.out))
    rows = rows_of(costs, sources, entries, sizes)
    loops = all_loops(sources, values)
    open_rows = [row for row in rows if row.why]
    print("wcet      %d entries, %d with a formula, %d open" % (len(rows), len(rows) - len(open_rows), len(open_rows)))
    if args.missing:
        for row in open_rows:
            if args.missing in row.entry:
                print(row.entry + "\n    " + row.why.replace("; ", "\n    "))
    if args.write:
        values["open"] = {row.entry: "" for row in open_rows}
        page = with_region(matrix.rfc.read(PAGE), region_text(rows, values, reasons, loops))
        table = with_times_of(table_text(rows), matrix.rfc.read(TABLE) if os.path.isfile(TABLE) else "")
        for path, text in ((REGISTER, register_text(values, reasons, head)), (TABLE, table), (PAGE, page)):
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
    if args.check:
        table = matrix.rfc.read(TABLE) if os.path.isfile(TABLE) else ""
        problems = problems_of(rows, values, sources, table, loops)
        page = matrix.rfc.read(PAGE)
        if plain(with_region(page, region_text(rows, values, reasons, loops))) != plain(page):
            problems.append("docs/wcet.md does not have the tables of this program: run --write")
        for line in problems[:60]:
            print(line)
        print("%d differences between docs/wcet.tsv, ceilings.txt and the program" % len(problems))
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
