#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write test/CMakeLists.txt from test/test_matrix.json.

The matrix is the single statement of what an env compiles. That is its flags, its `+<glob>` source filter, the base
that it extends, and the suite directories that it runs. This renders that into a CMake project with one executable
target and one `add_test` for each SUITE. Thus `ctest` runs what `test/harness.py run` runs.

The matrix stays the source of truth. A person writes nothing into the generated file. After an edit of the matrix, run
this again, and the build follows the matrix.

    python tools/harness.py build cmake            # write test/CMakeLists.txt
    python tools/harness.py build cmake --check    # fail if it is stale, write nothing

Then, out of tree:

    cmake -S test -B build/native
    cmake --build build/native -j
    ctest --test-dir build/native
"""

import argparse
import glob as _glob
import json
import os
import re
import subprocess
import sys

import gen_suites

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
MATRIX = os.path.join(ROOT, "test", "test_matrix.json")
OUT = os.path.join(ROOT, "test", "CMakeLists.txt")
OWED = os.path.join(ROOT, "test", "yanked_includes.json")

# The include dirs of every env, for each name that it gives. -Iinclude is the implicit include_dir of PlatformIO, where
# protocore.h is. Nothing here is pio, and thus this list states each dir. The last three are the roots of MMgr in
# include/CMakeLists.txt. They are mmgr.h, <module>/<module>.h, and embedded_types. idemIP includes its own headers as
# "src/..." from the root include/idemIP. That root comes before the repository root.
BASE_INCLUDES = [
    "test/core_setup/hal/host",
    "test/support",
    "src",
    "include",
    "include/idemIP",
    ".",
    "include/MMgr/include",
    "include/MMgr/src",
    "include/embedded_types/include",
]

GENERATED_RUNNER = "unity_runner.c"


def rel(path):
    return os.path.relpath(path, ROOT).replace("\\", "/")


def inherited(envs, name, key, seen=None):
    """An env's @p key with its base chain in front of it, base first."""
    seen = seen or set()
    if name in seen or name not in envs:
        return []
    seen.add(name)
    e = envs[name]
    out = []
    base = e.get("base", "")
    if base.startswith("env:"):
        out = inherited(envs, base[len("env:") :], key, seen)
    return out + list(e.get(key, []))


def split_flags(flags):
    """The flags of an env as (include dirs, defines), with no ini interpolation."""
    incs, defs = [], []
    it = iter(flags)
    for f in it:
        if f.startswith(("${", ";")):
            continue
        if f.startswith("-I"):
            incs.append((f[2:] if len(f) > 2 else next(it, "")).strip())
        elif f.startswith("-D"):
            defs.append(f[2:])
    for b in BASE_INCLUDES:
        if b not in incs:
            incs.append(b)
    return incs, defs


def expand_interpolation(envs, globs, seen=None):
    """Replace `${env:NAME.build_src_filter}` with that env's own filter, chased through its base.

    The matrix writes "everything that env compiles" in the form of platformio.ini. A direct build must expand it. If
    not, the link does not have the whole stack of the entry, and nothing reports it.
    """
    seen = seen or set()
    out = []
    for g in globs:
        m = g.strip()
        if m.startswith("${env:") and m.endswith(".build_src_filter}"):
            other = m[len("${env:") : -len(".build_src_filter}")]
            if other in seen or other not in envs:
                continue
            seen.add(other)
            out += expand_interpolation(envs, inherited(envs, other, "src"), seen)
            continue
        out.append(g)
    return out


def resolve_src(globs):
    """Expand `+<glob>` entries into repo-relative .c paths, under src/ first then the repo root.

    The result has each path one time, for any count of entries that reach it. An env that extends a base gets the
    filter of that base, and then names files of its own. One .c that compiles two times defines each of its symbols two
    times, and the linker refuses that.
    """
    out, seen, missing = [], set(), []
    for g in globs:
        stem = g
        if stem.startswith("+<") and stem.endswith(">"):
            stem = stem[2:-1]
        elif stem.startswith("-<"):
            continue  # an exclusion; the filter here is additive
        stem = stem.replace("../", "")
        hits = []
        for cand in ("src/" + stem, stem):
            full = os.path.join(ROOT, cand)
            if os.path.isfile(full):
                hits = [cand.replace("\\", "/")]
                break
            found = [rel(h) for h in _glob.glob(full, recursive=True) if h.endswith(".c")]
            if found:
                hits = sorted(found)
                break
        if not hits:
            missing.append(g)
            continue
        for h in hits:
            if h not in seen:
                seen.add(h)
                out.append(h)
    return out, missing


def reached_headers(test):
    """Header names one suite includes, one level on from the host mocks it names.

    A suite reaches littlefs through test/core_setup/hal/host/lfs_mock.h, and does not name lfs.h. Thus the step also
    reads the includes of the headers that the suite names. This is the rule of _reached_headers in test/harness.py.
    Thus both build paths pull in the same packages.
    """
    sd = os.path.join(ROOT, "test", *test.split("/"))
    names, text = set(), []
    try:
        for f in os.listdir(sd):
            if f.endswith((".c", ".h")):
                with open(os.path.join(sd, f), encoding="utf-8", errors="replace") as fh:
                    text.append(fh.read())
    except OSError:
        return names
    hal = os.path.join(ROOT, "test", "core_setup", "hal", "host")
    seen, i = set(), 0
    while i < len(text):
        t = text[i]
        i += 1
        for inc in re.findall(r'#\s*include\s*[<"]([^">]+)[">]', t):
            base = os.path.basename(inc)
            names.add(base)
            cand = os.path.join(hal, base)
            if base not in seen and os.path.isfile(cand):
                seen.add(base)
                with open(cand, encoding="utf-8", errors="replace") as fh:
                    text.append(fh.read())
    return names


def lib_packages(envname):
    """A lib_dep's include dir and sources, which pio passes and a plain CMake build does not.

    The step treats Unity on its own, because every env links it. All else under the libdeps of an env is a package that
    the env asks for. The tree has only littlefs, and the host mount mock reaches it. The include dir costs nothing to
    add, and thus the step always adds it. The sources compile only when the suite reaches the package. The reason is
    that pio installs a package for each env, and the suite of that env can ignore it.

    The step reads .pio/libdeps/host (`test/harness.py libs`) first. Thus the generated file names one location that a
    fresh checkout can make again. An older checkout can have a directory for each env. The step reads it only where the
    shared directory is not there.
    """
    host = os.path.join(ROOT, ".pio", "libdeps", "host")
    base = host if os.path.isdir(host) else os.path.join(ROOT, ".pio", "libdeps", envname)
    if not os.path.isdir(base):
        return [], []
    incs, pkgs = [], []
    for d in sorted(os.listdir(base)):
        if d == "Unity":
            continue
        inc = os.path.join(base, d, "include")
        src = os.path.join(base, d, "src")
        if not os.path.isdir(inc) or not os.path.isdir(src):
            continue
        incs.append(rel(inc))
        heads = [h for h in os.listdir(inc) if h.endswith(".h")]
        srcs = [rel(os.path.join(src, f)) for f in sorted(os.listdir(src)) if f.endswith(".c")]
        pkgs.append((heads, srcs))
    return incs, pkgs


def first_sentence(text):
    """The text up to the first '.', '!' or '?' that has a space or the end after it, or all of the text.

    The stop must have one character or more before it. Thus a desc that opens on a stop runs on to the next one.
    """
    for i in range(1, len(text)):
        if text[i] in ".!?" and (i + 1 == len(text) or text[i + 1].isspace()):
            return text[: i + 1]
    return text


def target_names(name, tests):
    """One target name per suite: the env alone when it runs one, else the env plus the suite.

    Each suite has its own Unity main(). Thus an env that runs several suites links several mains into one image. The
    direct compile in test/harness.py builds one binary for each suite dir, and this does the same. Two suites in one
    env can share a leaf name, as the two `test_server` of native_ssh do. Thus the suffix grows to the left through the
    path, until every name in the env is different.
    """
    if len(tests) == 1:
        return {tests[0]: name}
    parts = {t: t.split("/") for t in tests}
    depth = 1
    while True:
        out = {t: name + "__" + "_".join(p[-depth:]) for t, p in parts.items()}
        if len(set(out.values())) == len(tests) or depth >= max(len(p) for p in parts.values()):
            return out
        depth += 1


def cmake_escape(s):
    return s.replace("\\", "/").replace('"', '\\"')


# The head of test/CMakeLists.txt, before the targets. It is CMake, and thus it is in a .cmake file.
with open(os.path.join(HERE, "test_cmakelists_template.cmake"), encoding="utf-8") as _template:
    HEADER = _template.read()


def load_owed():
    """What each source file owes because a header no longer carries it (tools/dev_env/yank_includes.py).

    A yanked include is a dependency that moves, and not one that goes out. Each entry becomes a forced include on
    exactly that source file. Thus the build states what the header stated before.
    """
    if not os.path.isfile(OWED):
        return {}
    with open(OWED, encoding="utf-8") as f:
        return json.load(f).get("owed", {})


def render_owed(owed):
    if not owed:
        return ""
    out = [
        "\n# Includes a header no longer carries (test/yanked_includes.json). Forced onto the one source\n"
        "# file that owes each, so nothing else pays for it.\n"
    ]
    for src in sorted(owed):
        incs = owed[src]
        if not incs:
            continue
        opts = []
        for w in incs:
            opts.append("-include")
            opts.append(w.strip('"<>'))
        out.append(
            'set_source_files_properties("${PROTOCORE_ROOT}/%s" PROPERTIES COMPILE_OPTIONS "%s")\n'
            % (cmake_escape(src), ";".join(opts))
        )
    return "".join(out)


def make_runner(test):
    """Generate the suite's unity_runner.c through the test harness. True when one is on disk after.

    The generator of Unity is under .pio/libdeps. Thus this fails on a checkout that does not have it installed. In that
    case, the step must not write a truncated CMakeLists.
    """
    sd = os.path.join(ROOT, "test", *test.split("/"))
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "test", "harness.py"), "runners", "gen", rel(sd)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return os.path.isfile(os.path.join(sd, GENERATED_RUNNER))


def render(envs, warn, dropped, make_runners=True):
    """The text of test/CMakeLists.txt. With make_runners False, a missing runner does not drop its target.

    The text of a target does not depend on its runner. Thus a check of the file renders each target, also on a
    checkout with no runners and no Unity generator, and writes no runner.
    """
    out = [HEADER, render_owed(load_owed())]
    rendered = 0
    # What each suite directory declares itself to be. The step reads it one time. The matrix says which env runs which
    # suite, and the CMakeLists of the suite gives the parts of that suite.
    suites, _descents = gen_suites.declared()
    for name in sorted(envs):
        env = envs[name]
        if not name.startswith("native"):
            continue
        tests = env.get("tests", [])
        if not tests:
            continue
        srcs, missing = resolve_src(expand_interpolation(envs, inherited(envs, name, "src")))
        for g in missing:
            warn.append("%s: src filter matches nothing: %s" % (name, g))
        incs, defs = split_flags(inherited(envs, name, "flags"))
        lib_incs, lib_pkgs = lib_packages(name)
        # The comment of a target is the first sentence of its desc. The desc wraps onto more lines, and thus
        # the lines join first. The first line alone can stop in the middle of a sentence.
        joined = " ".join((env.get("desc") or "").split())
        desc = first_sentence(joined)
        targets = target_names(name, tests)
        for t in tests:
            # The directory of the suite states the files of the suite. The target has them, and an env names the suite,
            # and does not repeat its sources and its include path. The env still owns the items below. These are the
            # library slice that it compiles, its defines, and the package sources. The package sources are under
            # .pio/libdeps/<this env>/, and thus they are not a part of the suite.
            spec = suites.get(t)
            if spec is None:
                dropped.append(targets[t])
                warn.append("%s: the matrix runs %s and no CMakeLists declares it" % (targets[t], t))
                continue
            if (
                make_runners
                and not spec["own_main"]
                and not os.path.isfile(os.path.join(ROOT, "test", *t.split("/"), GENERATED_RUNNER))
            ):
                # The runner comes from a generator, and is not in the repository. Thus a fresh checkout has no runners.
                # protocore_add_suite() stops the configure, and names the runner, when one is not there, as a backstop.
                # This step makes each runner here. Thus a fresh checkout builds.
                if not make_runner(t):
                    dropped.append(targets[t])
                    warn.append(
                        "%s: no main() and no %s - run `test/harness.py runners gen`" % (targets[t], GENERATED_RUNNER)
                    )
                    continue

            # A lib_dep that the suite reaches must compile in. pio links it, but a plain CMake build does not. Without
            # it, the suite fails at the `#include <lfs.h>` of the mock.
            reached = reached_headers(t)
            pkg_srcs = []
            for heads, lib_srcs in lib_pkgs:
                if reached & set(heads):
                    pkg_srcs += lib_srcs

            out.extend(
                ["# %s\n" % desc if desc else "", "protocore_env(%s\n" % targets[t], "  SUITE %s\n" % t, "  SOURCES\n"]
            )
            for s in srcs + pkg_srcs:
                out.append('    "${PROTOCORE_ROOT}/%s"\n' % cmake_escape(s))
            if defs:
                out.append("  DEFINES\n")
                for d in defs:
                    out.append('    "%s"\n' % cmake_escape(d))
            out.append("  LIBS\n    pc_idemip\n")
            out.append("  INCLUDES\n")
            for i in incs + lib_incs:
                out.append('    "${PROTOCORE_ROOT}/%s"\n' % cmake_escape(i))
            out.append(")\n\n")
            rendered += 1
    return "".join(out), rendered


def main():
    ap = argparse.ArgumentParser(
        prog="gen_cmake", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--check", action="store_true", help="fail if the file is stale; write nothing")
    ap.add_argument("--quiet", action="store_true", help="only report problems")
    a = ap.parse_args()

    with open(MATRIX, encoding="utf-8") as f:
        envs = json.load(f)["envs"]

    warn = []
    dropped = []
    text, n = render(envs, warn, dropped, make_runners=not a.check)

    # A dropped target is a target that the file loses, and this file is in the repository. Refuse the write, and do not
    # give back a smaller CMakeLists that looks correct. A target drops for one of two reasons. The suite has no
    # declaration, or it needs a runner that is not there and that the generator cannot make. The warnings above say
    # which, per target.
    if dropped and not a.check:
        print(
            "gen_cmake: %d target(s) could not be rendered - a suite the matrix runs either has no\n"
            "  CMakeLists declaring it, or needs a %s that could not be generated.\n"
            "  test/CMakeLists.txt was NOT written - it would have lost those targets silently.\n"
            "  `harness.py build suites` reports the first; for the second, Unity's generator lives\n"
            "  under .pio/libdeps - install it, then re-run.\n"
            "  first few: %s" % (len(dropped), GENERATED_RUNNER, " ".join(sorted(dropped)[:5])),
            file=sys.stderr,
        )
        for w in warn:
            print("  " + w, file=sys.stderr)
        return 1

    if a.check:
        cur = ""
        if os.path.isfile(OUT):
            with open(OUT, encoding="utf-8") as f:
                cur = f.read()
        if cur != text:
            print("test/CMakeLists.txt is stale - run `python tools/harness.py build cmake`", file=sys.stderr)
            return 1
        if not a.quiet:
            print("test/CMakeLists.txt is current (%d targets)" % n)
        return 0

    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if not a.quiet:
        print("wrote %s: %d targets" % (rel(OUT), n))
    for w in warn:
        print("  " + w, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
