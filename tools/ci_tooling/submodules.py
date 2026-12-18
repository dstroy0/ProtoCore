#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The submodules of this tree, from .gitmodules.

MMgr, embedded_types and idemIP are submodules under include/. Each project has its own rules for its text, its
version and its tests. A check of ProtoCore reads only the files of ProtoCore, and it skips each path here.
"""

import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
PATH_LINE = re.compile(r"^\s*path\s*=\s*(\S+)\s*$", re.MULTILINE)


def paths(root=ROOT):
    """Each submodule path of .gitmodules under root, repo-relative with a closing slash."""
    gitmodules = os.path.join(root, ".gitmodules")
    if not os.path.isfile(gitmodules):
        return ()
    with open(gitmodules, encoding="utf-8") as handle:
        return tuple(path.rstrip("/") + "/" for path in PATH_LINE.findall(handle.read()))


PATHS = paths()


def is_submodule(path):
    """True for a repo-relative path inside a submodule. Both slash forms are accepted."""
    rel = path.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    return (rel + "/").startswith(PATHS)
