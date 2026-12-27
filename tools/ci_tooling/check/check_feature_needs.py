#!/usr/bin/env python3
"""Fail if a feature needs another one, and the build does not say which.

A build states each feature that it wants, and no feature turns another one on. Thus a feature that calls
the code of another one stops the build with a message that names it::

    #error "ProtoCore: PROTOCORE_ENABLE_WAMP requires PROTOCORE_ENABLE_JSON"

With no such message, the user gets the errors of the compiler, and those name types and calls of the library.

What it checks: it turns each feature on alone, and compiles each source of ``src/`` that names the feature.
Where a message names one more feature, it turns that one on too, and compiles again. In the end each source
compiles, or a message of the library names a switch.

Usage::

    python -m tools.ci_tooling.check.check_feature_needs
    python -m tools.ci_tooling.check.check_feature_needs PROTOCORE_ENABLE_WAMP

Exit status is 1 when a feature does not say what it needs, else 0.
"""

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys

from tools.ci_tooling.lib import doc_region as dr

_ROOT = dr.repo_root(__file__)
INCS = ["-Itest/core_setup/hal/host", "-Itest/support", "-Isrc", "-Iinclude", "-I."]
BASE = ["-std=c11", "-D_POSIX_C_SOURCE=200809L", "-fsyntax-only", "-Werror=implicit-function-declaration"]
FEATURE = re.compile(r"PROTOCORE_ENABLE_\w+")
# A message of the library: an #error, or a static assertion, that names a switch.
MESSAGE = re.compile(r'(?:#error "ProtoCore:|static assertion failed: ").*?PROTOCORE_ENABLE_\w+')
ROUNDS = 12


def _read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def sources(root):
    """Each .c file of src/ that a host compiles, with its text."""
    found = {}
    for top, _dirs, files in os.walk(os.path.join(root, "src")):
        place = os.path.relpath(top, root).replace(os.sep, "/")
        # The code of a vendor needs the headers of that vendor.
        if "/ports/" in place + "/" and not re.search(r"/(?:host|portable)(?:/|$)", place):
            continue
        for name in files:
            if name.endswith(".c"):
                found[place + "/" + name] = _read(os.path.join(top, name))
    return found


def features(root):
    """Each switch that a header of src/ gives a default."""
    names = set()
    for top, _dirs, files in os.walk(os.path.join(root, "src")):
        for name in files:
            if name.endswith(".h"):
                text = _read(os.path.join(top, name))
                names.update(re.findall(r"^#ifndef (PROTOCORE_ENABLE_\w+)", text, re.M))
    return sorted(names)


def compile_errors(flags, source):
    """The errors of the compiler for @p source with only @p flags on."""
    cc = shutil.which("gcc") or "cc"
    words = [cc] + BASE + ["-D%s=1" % one for one in flags] + INCS + [source]
    done = subprocess.run(words, capture_output=True, text=True, cwd=_ROOT)
    return [line for line in done.stderr.splitlines() if "error:" in line] if done.returncode else []


def check(name, files, errors=compile_errors):
    """The errors of @p name that no message of the library explains, and the features that it got."""
    mine = [path for path, text in sorted(files.items()) if re.search(r"\b%s\b" % name, text)]
    flags = [name]
    for _ in range(ROUNDS):
        need, wrong = set(), []
        for path in mine:
            lines = errors(flags, path)
            said = [line for line in lines if MESSAGE.search(line)]
            for line in said:
                other = [one for one in FEATURE.findall(line) if one not in flags]
                need.update(other[:1] if " or " in line else other)
            if lines and not said:
                wrong.append(lines[0])
        if not need:
            break
        flags += sorted(need)
    return wrong, flags[1:]


def main(argv=None):
    words = sys.argv[1:] if argv is None else argv
    names = words or features(_ROOT)
    files = sources(_ROOT)
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, (wrong, got) in zip(names, pool.map(lambda one: check(one, files), names)):
            if wrong:
                bad += 1
                print("%s%s does not say what it needs:" % (name, "".join(" + " + one for one in got)))
                for line in wrong[:3]:
                    print("  " + line)
    print("%d features, and %d do not say what they need" % (len(names), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
