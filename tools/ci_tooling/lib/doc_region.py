#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Primitives for writing generated regions into tracked documents.

Each generator does the same four steps here: find the repo root, find a marked
region, replace it, and support --check. A generator must not do these steps itself.

* prettier formats markdown after a generator runs. Thus a byte compare in --check
  can report STALE on each run. `Region` puts its body between prettier-ignore
  markers. Thus the compare stays exact, and it finds each real change. A compare
  that collapses whitespace first does not find the changes that --check is for.

* `repo_root()` searches for a marker. It does not count dirname levels. Thus the
  depth of a script does not change the root that it finds.

* `apply` keeps the line endings of the file that it reads, CRLF or LF.

* A `str.replace` that matches nothing gives back the original string. Then a
  generator reports success and writes the stale text. `sub_once` and `re_sub_once`
  stop the run in that case.
"""

import os
import re
import sys

from tools import findroot


def repo_root(start=None):
    """The repo root, from tools.findroot. The function ignores `start`, because each file of the
    repo has the same root. Callers that give a path still work."""
    del start
    return findroot.root()


def tool_id(script_path):
    """Repo-relative path of a generator, for its own markers.

    The path comes from the file, and not from a fixed string. Thus a marker
    names the new path after the generator moves.
    """
    return os.path.relpath(os.path.abspath(script_path), repo_root(script_path)).replace(os.sep, "/")


def sub_once(text, old, new, what):
    """Replace exactly once, or fail loudly.

    At the call site, a replace that does nothing looks the same as a success. It
    then writes the stale text that it had to replace.
    """
    if old not in text:
        raise SystemExit(f"doc_region: {what}: pattern not found verbatim; refusing to write")
    return text.replace(old, new, 1)


def re_sub_once(text, pattern, repl, what, flags=0):
    """Regex counterpart of `sub_once`: substitute exactly once, or fail.

    Generators often patch a sentence outside their region ("ships N runnable
    examples"). `re.sub(..., count=1)` returns the text unchanged when the words
    around the number change. Then the generator does not change the number, and it
    still reports success.
    """
    new, n = re.subn(pattern, repl, text, count=1, flags=flags)
    if n != 1:
        raise SystemExit(f"doc_region: {what}: pattern {pattern!r} matched {n} times; " "refusing to write")
    return new


def fenced_code(md, lang=None):
    """Yield (language, code, start_line) for each fenced block in `md`.

    The checkers that read example READMEs use it. A person writes the
    annotated-source blocks of those READMEs, and no generator writes them. Thus
    a checker validates the code where it is, and does not generate it again.
    """
    for m in re.finditer(r"^([ \t]*)```([^\n`]*)\n(.*?)^\1```[ \t]*$", md, re.S | re.M):
        info = m.group(2).strip()
        if lang is None or info.split(":")[0].strip() == lang:
            yield info, m.group(3), md[: m.start()].count("\n") + 1


class Region:
    """One generated region inside one document.

    The marker text holds `tool`. Thus the document always names the file that
    owns the region. The body tells `prettier` not to change it. Thus --check
    can compare bytes.
    """

    def __init__(self, doc, key, tool, prettier_ignore=True):
        self.doc = doc
        self.key = key
        self.tool = tool
        self.prettier_ignore = prettier_ignore

    @property
    def begin(self):
        return f"<!-- BEGIN GENERATED {self.key} ({self.tool}) -->"

    @property
    def end(self):
        return f"<!-- END GENERATED {self.key} -->"

    def wrap(self, body):
        body = body.strip("\n")
        if self.prettier_ignore:
            # prettier runs after every generator; without this it re-pads tables
            # and the next --check reports STALE on content that did not change.
            body = f"<!-- prettier-ignore-start -->\n\n{body}\n\n<!-- prettier-ignore-end -->"
        return f"{self.begin}\n\n{body}\n\n{self.end}"

    def replace_in(self, text, body):
        if self.begin not in text or self.end not in text:
            raise SystemExit(f"doc_region: {self.doc}: missing markers for {self.key}\n  expected: {self.begin}")
        block = self.wrap(body)
        return re.sub(re.escape(self.begin) + r".*?" + re.escape(self.end), lambda _m: block, text, flags=re.S)


def apply(doc, bodies, check=False, label=None, transform=None):
    """Write every region of one document, or report staleness.

    `bodies` maps Region -> rendered body. The compare is byte for byte, because
    prettier does not change the regions. The written file keeps the line endings
    of the file as read.

    `transform` is an optional callable. It takes the whole document after the
    regions change. It updates the counts and dates that generators keep in prose
    OUTSIDE their region. Use `sub_once` / `re_sub_once` inside it. Then a sentence
    with new words stops the run, and the run does not write a stale number.
    """
    path = doc if os.path.isabs(doc) else os.path.join(repo_root(), doc)
    with open(path, "r", encoding="utf-8", newline="") as fh:
        raw = fh.read()
    nl = "\r\n" if "\r\n" in raw else "\n"
    flat = raw.replace("\r\n", "\n")

    new = flat
    for region, body in bodies.items():
        new = region.replace_in(new, body)
    if transform is not None:
        new = transform(new)

    name = label or os.path.relpath(path, repo_root())
    if check:
        if new != flat:
            print(f"STALE: {name} generated regions are out of date", file=sys.stderr)
            return 1
        print(f"{name}: generated regions up to date")
        return 0

    if new != flat:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(new.replace("\n", nl))
        print(f"wrote {name}: {', '.join(r.key for r in bodies)}")
    else:
        print(f"{name}: unchanged")
    return 0
