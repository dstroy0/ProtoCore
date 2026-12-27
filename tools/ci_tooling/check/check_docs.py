#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The check of the citations of the docs: it fails when a doc cites a thing that the tree does not have.

A doc can go out of date with no failure. This check reads the citations that a program can verify:

  1. a relative link to no file
  2. a ``PROTOCORE_*`` name that no code of the tree holds
  3. a ``protocore_*`` function that no code of the tree holds
  4. a ``src/`` path in the text, outside a link, that does not exist
  5. a ``native_*`` test env that test/test_matrix.json does not hold
  6. a call in a code sample to a ``protocore_*`` function that the tree does not have
  7. a call in a code sample with a count of arguments that no declaration of the function has
  8. a copy of a sketch, with its ``@file`` line, that is not the same as the sketch

The check does not read three kinds of text. Doxygen resolves an ``@ref`` target against its source, and not against
the files. A C++ lambda ``[](args)`` has the shape of a markdown link. A URL points outside the tree.

Run: python -m tools.ci_tooling.check.check_docs [--all] [--strict]

The option --all prints each finding of a file, and not the first twelve only.

The option --strict also checks two forms of a function name that the default scan does not read. These are
`protocore_x` with no argument list, and protocore_x() with no backticks.
"""

import os
import re
import subprocess
import sys
from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)

LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FLAG = re.compile(r"`(PROTOCORE_[A-Z0-9_]+)`")
FUNC = re.compile(r"`(protocore_[a-z0-9_]+)\(\)`")
SRCPATH = re.compile(r"`(src/[A-Za-z0-9_./-]+)`")
ENV = re.compile(r"`(native_[a-z0-9_]+)`")

# FUNC reads a function name with backticks and an argument list. The default scan does not read two other forms. Thus
# its count is the least count of the stale function names:
#
#   `protocore_x`     with backticks, and no argument list
#   protocore_x()     with an argument list, and no backticks
#
# A stale name in these forms can hide an example that does not compile. The default scan keeps them out, because they
# give many findings, and these findings would hide the signal of the gate. --strict reads them.
FUNC_NO_PARENS = re.compile(r"`(protocore_[a-z0-9_]+)`")
FUNC_BARE = re.compile(r"(?<![`\w])(protocore_[a-z0-9_]+)\(\)")

# SAMPLE finds a code sample in C or C++, and CALL finds the start of a call in it. SKETCH_COPY finds the name of a
# sketch in its copy. NO_CODE finds a comment or a string, which holds no call.
SAMPLE = re.compile(r"^```(?:c|cpp|ino|arduino)\n(.*?)^```", re.S | re.M)
CALL = re.compile(r"\b(protocore_[a-z0-9_]+)\s*\(")
SKETCH_COPY = re.compile(r"@file (\S+\.ino)")
NO_CODE = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)


def calls(code):
    """The name and the count of arguments of each call to a protocore_* function in code.

    A call that shows ``...`` for its arguments has no count, and its count is None.
    """
    code = NO_CODE.sub(lambda hit: " " if hit.group(0).startswith("/") else "0", code)
    found = []
    for m in CALL.finditer(code):
        depth, commas, at = 1, 0, m.end()
        while at < len(code) and depth:
            char = code[at]
            depth += (char in "([{") - (char in ")]}")
            commas += char == "," and depth == 1
            at += 1
        inside = code[m.end() : at - 1].strip()
        if depth or "..." in inside:
            count = None
        else:
            count = commas + 1 if inside not in ("", "void") else 0
        found.append((m.group(1), count))
    return found


def declared_counts(code):
    """For each protocore_* function or macro that a header declares: each count of arguments that it can have."""
    counts = {}
    for name, count in calls(code):
        counts.setdefault(name, set()).add(count)
    return counts


def sh(*a):
    return subprocess.run(a, cwd=ROOT, capture_output=True, text=True).stdout


def read(p):
    try:
        with open(os.path.join(ROOT, p), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def main() -> int:
    # The list of each file shows twelve findings at most. --all shows each finding.
    show_all = "--all" in sys.argv[1:]

    # --strict also reads the two forms of a function name that FUNC does not read. The gate of CI does not set it.
    strict = "--strict" in sys.argv[1:]

    mds = [f for f in sh("git", "ls-files", "*.md").split() if f]

    # Each PROTOCORE_ and protocore_ token in the code of the tree, and not only each macro. PROTOCORE_OK is an enum
    # member, and a struct of static constexpr can hold a PROTOCORE_ name. The question is whether the name exists.
    #
    # The library, its entry header and the ports are in src/. The ports hold PROTOCORE_VENDOR_* and the
    # PROTOCORE_HW_* of the board profiles. The tests in test/ hold names of their own. The programs in
    # examples/ hold their variables, such as PROTOCORE_SSH_KEY_PINS of the SSH host example.
    src_blob = "".join(
        read(f)
        for f in sh(
            "git",
            "ls-files",
            "src/*.h",
            "src/*.c",
            "src/*.cpp",
            "test/core_setup/*.h",
            "test/core_setup/*.c",
            "test/core_setup/*.cpp",
            "test/*.h",
            "test/*.c",
            "test/*.cpp",
            "test/penetration_testing/*.h",
            "test/penetration_testing/*.c",
            "test/penetration_testing/*.cpp",
            "examples/*.c",
            "examples/*.h",
            "examples/*.ino",
        ).split()
    )
    known_flags = set(re.findall(r"\b(PROTOCORE_[A-Z0-9_]+)\b", src_blob))
    known_funcs = set(re.findall(r"\b(protocore_[a-z0-9_]+)\s*\(", src_blob))

    headers = "".join(read(f) for f in sh("git", "ls-files", "src/*.h").split())
    counts = declared_counts(headers)

    # The checks of names and envs read only the docs of the library as it is. Three other kinds of doc can name a
    # thing that the tree does not have, and these names are not findings:
    #
    #   plan      ROADMAP.md names PROTOCORE_ENABLE_* flags of features to come.
    #   record    BUGS.md, AUDIT.md, CHANGELOG.md and DELIVERED.md keep a record. A change to a name there would
    #             make the record false.
    #   example   SYMBOLS.md gives the rules of the names. Its examples show a shape, and do not name a real symbol.
    #
    # The check of the links reads each doc. A link to no file is a defect in each kind of doc.
    NOT_PRESENT_TENSE = {
        "docs/ROADMAP.md",  # plan
        "docs/BUGS.md",  # record
        "docs/AUDIT.md",  # record
        "docs/CHANGELOG.md",  # record, from a generator
        "docs/DELIVERED.md",  # record
        "docs/SYMBOLS.md",  # example
    }

    # The envs of test/test_matrix.json, and the shared base sections that they extend. A native_stack_* base section
    # is a key of the matrix as an env is. The matrix holds the native envs, and platformio.ini does not.
    known_envs = set(re.findall(r'"(native\w*)"\s*:\s*\{', read("test/test_matrix.json")))

    bad = []
    for f in mds:
        text = read(f)
        d = os.path.dirname(f)

        for m in LINK.finditer(text):
            t = m.group(1).split("#")[0].strip()
            if not t or t.startswith(("http://", "https://", "mailto:", "#", "@")) or " " in t or "*" in t:
                continue  # url, doxygen @ref, or a C++ lambda
            if not os.path.exists(os.path.join(ROOT, os.path.normpath(os.path.join(d, t)))):
                bad.append((f, "dead link", t))

        if f not in NOT_PRESENT_TENSE:
            for m in FLAG.finditer(text):
                if m.group(1) not in known_flags:
                    bad.append((f, "unknown flag", m.group(1)))
            for m in FUNC.finditer(text):
                if m.group(1) not in known_funcs:
                    bad.append((f, "unknown function", m.group(1)))
            for m in SAMPLE.finditer(text):
                for name, count in calls(m.group(1)):
                    if name not in known_funcs:
                        bad.append((f, "unknown function in a sample", name))
                    elif count is not None and name in counts and not counts[name] & {count, None}:
                        bad.append((f, "wrong count of arguments in a sample", name))
                copy = SKETCH_COPY.search(m.group(1))
                if copy and m.group(1).rstrip() != read(os.path.join(d, copy.group(1)).replace("\\", "/")).rstrip():
                    bad.append((f, "copy of a sketch is not the sketch", copy.group(1)))
            if strict:
                # A finding of --strict has its own kind. Thus the report shows what the default scan does not read.
                seen = {m.group(1) for m in FUNC.finditer(text)}
                for pattern in (FUNC_NO_PARENS, FUNC_BARE):
                    for m in pattern.finditer(text):
                        name = m.group(1)
                        if name not in known_funcs and name not in seen:
                            bad.append((f, "unknown function (strict)", name))
            for m in ENV.finditer(text):
                if m.group(1) not in known_envs:
                    bad.append((f, "unknown test env", m.group(1)))

        for m in SRCPATH.finditer(text):
            p = m.group(1)
            # In a README of a bench or an example, `src/main.cpp` names a file of a general project, and not a path of
            # this repository. The check reads only a path with two slashes or more.
            if p.count("/") < 2:
                continue
            if not os.path.exists(os.path.join(ROOT, p)):
                bad.append((f, "missing src path", p))

    if bad:
        print("check_docs: documentation cites things the tree does not have:\n", file=sys.stderr)
        by_file = {}
        for f, kind, what in bad:
            by_file.setdefault(f, []).append((kind, what))
        for f in sorted(by_file):
            print(f"  {f}", file=sys.stderr)
            entries = sorted(set(by_file[f]))
            shown = entries if show_all else entries[:12]
            for kind, what in shown:
                print(f"      [{kind}] {what}", file=sys.stderr)
            if len(entries) > len(shown):
                print(f"      ... and {len(entries) - len(shown)} more, --all prints them", file=sys.stderr)
        # The list of each file shows each finding one time. The count of occurrences counts each repeat too. The line
        # gives the two counts, and names each.
        distinct = sum(len(set(v)) for v in by_file.values())
        print(
            f"\n{distinct} distinct stale citation(s) in {len(by_file)} file(s), {len(bad)} occurrence(s).",
            file=sys.stderr,
        )
        return 1

    print(f"check_docs: OK - {len(mds)} markdown files, every checked citation resolves.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
