#!/usr/bin/env python3
# ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""
bench.py - the one entry point for the microbenchmark matrix.

The counterpart to test/harness.py: same discipline, same shape, for
test/performance_benching instead of the native test suite. `bench.py help` is the whole surface:

```
  help    every command's help in one call, or one command's
  add     splice a new bench into bench_matrix.json
  update  change an existing bench's flags / src / desc
  gen     regenerate every bench project's platformio.ini from the matrix
  list    print the benches the matrix defines
  deps    fill each bench's src list from the include closure of its main.c
  check   compile the main.c of each bench, and compare the switches of its two build files
  run     build and run benches on the host, through test/core_setup/hal/host
  flash   build and upload one bench to a device, through pio
```

bench_matrix.json is the single source of truth. Nobody edits it by hand. Every change takes the
lock of the table, and splices the change as text. Thus the file keeps its format. The change then
parses the file again, to prove that no other bench moved. `gen` generates the platformio.ini of
each project, and discards each hand edit.
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "test"))

from harness import lock_acquire, lock_release, read_table, splice_after, splice_replace, write_verified  # noqa: E402

TABLE = os.path.join(HERE, "bench_matrix.json")
COMMON = os.path.join(HERE, "common")

# The per-project ini is one template: only the relative depth and the -D flags vary.
INI_HEAD = "; On-device CCOUNT microbenchmark. See performance_benching/README.md."


def render_ini(entry):
    """The project's platformio.ini, at the depth its path sits."""
    depth = len(entry["path"].split("/"))
    up = "../" * depth
    lines = [
        INI_HEAD,
        "[platformio]",
        "src_dir = main",
        "extra_configs = %scommon.ini" % up,
        "",
        "[env:esp32s3]",
        "extends = common_s3",
        "lib_deps = symlink://%s../" % up,
        "build_flags =",
        "    ${common_s3.build_flags}",
        "    -I%scommon" % up,
    ]
    lines += ["    " + f for f in entry.get("flags", [])]
    return "\n".join(lines) + "\n"


def load():
    with open(TABLE, encoding="utf-8") as fh:
        return json.load(fh)["envs"]


def bench_dir(entry):
    return os.path.join(HERE, *entry["path"].split("/"))


# ---------------------------------------------------------------------------
# add / update
# ---------------------------------------------------------------------------


def cmd_add(a):
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the bench table lock")
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        if a.name in envs:
            print("bench already present:", a.name)
            return 1
        if a.after not in envs:
            print("anchor bench not found:", a.after)
            return 1
        d = os.path.join(HERE, *a.path.split("/"))
        if not os.path.isfile(os.path.join(d, "main", "main.c")):
            print("no main/main.c under test/performance_benching/%s" % a.path)
            return 1
        entry = {"desc": a.desc, "path": a.path, "flags": list(a.flags), "src": list(a.src)}
        text = splice_after(text, a.after, a.name, entry)
        rc = write_verified(TABLE, text, before, {a.name}, {a.name: entry})
        if rc == 0:
            print("added %s; run: bench.py gen" % a.name)
        return rc
    finally:
        lock_release(lock)


def cmd_rename(a):
    """Change the key of a bench. A module that moves takes the name of its bench with it. The table stores the name,
    and does not derive it. Thus with no change here, the table continues to name the old tree of the module."""
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the bench table lock")
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        if a.name not in envs:
            print("bench not found:", a.name)
            return 1
        if a.to in envs:
            print("bench already present:", a.to)
            return 1
        entry = json.loads(json.dumps(envs[a.name]))
        # The code splices the key as text. Thus the rest of the table keeps its format.
        old_key = '    "%s": {' % a.name
        if text.count(old_key) != 1:
            print("the key is not unique in the table:", a.name)
            return 1
        text = text.replace(old_key, '    "%s": {' % a.to, 1)
        after = json.loads(text)
        if after["envs"].get(a.to) != entry or a.name in after["envs"]:
            print("the rename did not round-trip:", a.name)
            return 1
        for k in envs:
            if k == a.name:
                continue
            if envs[k] != after["envs"].get(k):
                print("collateral change in", k)
                return 1
        with open(TABLE, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print("renamed %s -> %s; run: bench.py gen" % (a.name, a.to))
        return 0
    finally:
        lock_release(lock)


def cmd_update(a):
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the bench table lock")
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        if a.name not in envs:
            print("bench not found:", a.name)
            return 1
        entry = json.loads(json.dumps(envs[a.name]))  # a copy the splice is verified against
        for key, add, drop in (("flags", a.flags, a.drop_flags), ("src", a.src, a.drop_src)):
            cur = list(entry.get(key, []))
            for v in drop:
                if v in cur:
                    cur.remove(v)
                else:
                    print("not present in %s.%s: %s" % (a.name, key, v))
            for v in add:
                if v not in cur:
                    cur.append(v)
            entry[key] = cur
        if a.desc is not None:
            entry["desc"] = a.desc
        if entry == envs[a.name]:
            print("no change:", a.name)
            return 0
        text = splice_replace(text, a.name, entry)
        rc = write_verified(TABLE, text, before, {a.name}, {a.name: entry})
        if rc == 0:
            print("updated %s; run: bench.py gen" % a.name)
        return rc
    finally:
        lock_release(lock)


# ---------------------------------------------------------------------------
# gen / list
# ---------------------------------------------------------------------------


def cmd_gen(a):
    envs = load()
    stale = 0
    wrote = 0
    for name, e in envs.items():
        d = bench_dir(e)
        if not os.path.isdir(d):
            print("missing bench dir:", e["path"])
            return 1
        p = os.path.join(d, "platformio.ini")
        want = render_ini(e)
        cur = open(p, encoding="utf-8").read() if os.path.isfile(p) else None
        if cur == want:
            continue
        if a.check:
            print("out of date:", e["path"])
            stale += 1
            continue
        open(p, "w", encoding="utf-8", newline="\n").write(want)
        wrote += 1
    if a.check:
        print("%d of %d bench ini out of date" % (stale, len(envs)))
        return 1 if stale else 0
    print("wrote %d of %d bench platformio.ini" % (wrote, len(envs)))
    return 0


def cmd_list(a):
    envs = load()
    for name, e in envs.items():
        if a.verbose:
            print("%-34s %-42s %s" % (name, e["path"], " ".join(e.get("flags", []))))
        else:
            print(name)
    return 0


# ---------------------------------------------------------------------------
# deps: what each bench has to compile
# ---------------------------------------------------------------------------


# The host branch of the platform seam. These answer the calls that src/ makes through protocore_platform.h, and through
# the NVS and PHY seams. The vendor chooses the arm. Thus it is far from the header, and no include closure gets
# to it.
#
# The unit envs name the same files in their build_src_filter. The code derives the src list of a bench. Thus this
# code names them here.
#
# They go in an archive, and not on the link line. Thus the linker takes only the members that resolve a symbol. A bench
# that never gets to the PHY seam does not pull that arm in. It also does not link the needs of that arm. Built
# per bench: a body behind a PROTOCORE_ENABLE_* flag is present or empty, by the definitions of that bench.
HOST_ARMS = [
    "src/ports/portable/portable_platform.c",
    "test/core_setup/hal/host/host_platform.c",
    "src/ports/host/host_nvs.c",
    "test/core_setup/hal/host/physical/physical_mock.c",
]


def host_flags(entry):
    # The host has no bounded DRAM. Thus the arena sizes are far past the worst case of each bench, as in the test envs.
    # A failed span is then a defect, and not a budget. protocore.h is in include/. Every TU that names it compiles.
    # _mm_headers prunes the subtree under the umbrella, and keeps it out of the source list. The include path stays.
    incs = [
        "-Itest/core_setup/hal/host",
        "-Itest/support",
        "-Isrc",
        "-Iinclude",
        "-I.",
        "-I" + os.path.relpath(COMMON, ROOT).replace("\\", "/"),
    ]
    defs = ["-DPROTOCORE_SECURE_ARENA_SIZE=262144"]
    defs += [f for f in entry.get("flags", []) if f.startswith("-D")]
    return incs, defs


# The umbrella header. It names every module in the library. Thus what it reaches says nothing about
# what a bench measures.
UMBRELLA = "src/protocore.h"


def _mm_headers(cc, entry, main_c):
    """The src/ headers a TU pulls in on its own account, from the compiler's include tree.

    Read as a tree (-H), and not a flat list (-MM). Thus the code can prune the subtree under the umbrella. A bench
    measures one module. With no prune, a header that includes protocore.h makes the whole server its source list, for
    the same measured numbers. The prune keeps the path available, and every TU still compiles. Only the membership
    question ignores it.
    """
    incs, defs = host_flags(entry)
    cmd = [cc, "-H", "-fsyntax-only", "-std=c11", "-D_POSIX_C_SOURCE=200809L"] + defs + incs + [main_c]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        return None, r.stderr.strip()
    out = []
    prune_depth = None
    for line in r.stderr.split("\n"):
        m = re.match(r"^(\.+)\s+(\S.*?)\s*$", line)
        if not m:
            continue
        depth = len(m.group(1))
        if prune_depth is not None:
            if depth > prune_depth:
                continue  # included by the umbrella, not by this TU
            prune_depth = None
        p = os.path.relpath(os.path.abspath(os.path.join(ROOT, m.group(2))), ROOT).replace("\\", "/")
        if p == UMBRELLA:
            prune_depth = depth
            continue
        if p.startswith("src/") and p.endswith(".h"):
            out.append(p)
    return out, None


def _siblings_of(header):
    """The other .c files in a header's own directory that include it.

    One module is not always one .c. The files exc_decoder.c and exc_coredump.c both implement exc_decoder.h, and the namespace of
    one points at calls in the other. The test: a file that includes the header is a part of the module. A .c in the
    same directory that does not include the header is a different module. The code does not take it.
    """
    d = os.path.dirname(header)
    base = os.path.basename(header)
    # An include names the header from an include-path root, and not from the repo root. src/ is one of those roots.
    # Thus the code accepts both forms.
    wants = ['#include "' + header + '"', '#include "' + header[4:] + '"', '#include "' + base + '"']
    out = []
    for f in sorted(os.listdir(os.path.join(ROOT, d))):
        if not f.endswith(".c") or f == base[:-2] + ".c":
            continue
        p = (d + "/" + f).replace("\\", "/")
        with open(os.path.join(ROOT, p), "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if any(w in text for w in wants):
            out.append(p)
    return out


# A file-scope definition: a return type at column 0, then a name, then the parameter list. The pattern keeps `static`,
# and does not skip it. A definition behind a feature gate is still in the file that supplies the symbol. A wrong read
# costs nothing here (see symbol_index).
DEFN = re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*$", re.M)

# A file-scope object: a type at column 0, a name, then an initializer. Every module exports its namespace as one of
# these (`HttpNs Http = {...}`). A link with no `Http` lacks an object, and not a function. DEFN alone never sees it,
# and the closure stops with the name unresolved.
OBJDEFN = re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*(?:\[[^\]]*\])?\s*=[^=]", re.M)


def _defines(path):
    """The names a .c appears to define at file scope, read from its text.

    A compile of each source and a read of nm is exact, but costs minutes over the whole tree. The precision gives
    nothing. The code asks this table only for a symbol that a real link already reported as absent. Thus the code never
    looks up a listed name that the file does not really define. A read of the text gives the same answer here, at a
    thousandth of the cost.
    """
    with open(os.path.join(ROOT, path), "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    return set(DEFN.findall(text)) | set(OBJDEFN.findall(text))


# symbol -> the src/ .c that defines it. Built one time per run. The answer does not depend on the bench that asks. The
# code ignores feature gates by design. A symbol gets to this table only after a link reported it as absent. Thus a list
# of more than a given build defines cannot pull in a file that the linker did not ask for.
_SYM_INDEX = None


def symbol_index():
    global _SYM_INDEX
    if _SYM_INDEX is not None:
        return _SYM_INDEX
    _SYM_INDEX = {}
    for d, _dirs, files in os.walk(os.path.join(ROOT, "src")):
        for f in sorted(files):
            if not f.endswith(".c"):
                continue
            p = os.path.relpath(os.path.join(d, f), ROOT).replace("\\", "/")
            for s in _defines(p):
                _SYM_INDEX.setdefault(s, p)
    return _SYM_INDEX


def symbol_closure(cc, entry, incs, defs, srcs, out_dir, name, index, rounds=12):
    """Add the .c files that define the symbols that the link still lacks, until it lacks nothing.

    An include closure finds the own translation unit of a module. The sibling rule finds the other .c files of that
    module. Neither finds a definition in a different module with no header of its own on the path. Examples are
    send_text of response.c, regex_match of regex.c, and the pcap and uuid helpers.

    Only the linker knows what is really absent. Thus the code asks it. Link, read the undefined names, and add the src/
    file that defines each one.
    """
    exe = os.path.join(out_dir, "_deps_" + name + ".exe")
    main_c = os.path.relpath(os.path.join(bench_dir(entry), "main", "main.c"), ROOT).replace("\\", "/")
    # Built one time, and not one time per round. The arms depend on the flags of this bench, and those do not change
    # during the closure of its source list.
    lib, _err = host_arm_archive(cc, entry, incs, defs, out_dir, name)
    for _ in range(rounds):
        cmd = [cc, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O0"] + defs + incs + [main_c] + srcs
        if lib:
            cmd.append(lib)
        r = subprocess.run(cmd + ["-o", exe, "-lm"], capture_output=True, text=True, cwd=ROOT)
        if r.returncode == 0:
            return srcs, []
        missing = sorted(set(re.findall(r"undefined reference to [`']([^'`]+)'", r.stderr)))
        if not missing:
            return srcs, []
        added = [index[m] for m in missing if m in index and index[m] not in srcs]
        if not added:
            return srcs, missing
        for p in added:
            if p not in srcs:
                srcs.append(p)
    return srcs, []


def cmd_deps(a):
    """A header that has a .c beside it is a translation unit the bench has to link.

    Iterated to a fixpoint. A .c pulled in for main.c has its own include closure, and only that closure gets to the
    definitions that it needs (protomem, swar, ...). After that, the code resolves by symbol the names that the link
    still lacks. That is the only way to get to a definition that no header on the path declares.
    """
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("no gcc on PATH")
        return 1
    envs = load()
    names = a.benches or list(envs)
    resolved = {}
    for i, name in enumerate(names, 1):
        e = envs.get(name)
        if not e:
            print("unknown bench:", name)
            return 1
        main_c = os.path.relpath(os.path.join(bench_dir(e), "main", "main.c"), ROOT).replace("\\", "/")
        srcs = []
        pending = [main_c]
        seen_tu = set()
        dropped = set()
        failed = None
        while pending:
            tu = pending.pop()
            if tu in seen_tu:
                continue
            seen_tu.add(tu)
            headers, err = _mm_headers(cc, e, tu)
            if headers is None:
                if tu == main_c:
                    failed = err
                    break
                # A TU that does not preprocess under the flags of this bench adds nothing. In the list, it makes the
                # build fail on its includes. The sibling rule takes every .c that names the header. symbol_closure puts
                # back each of them that the link really needs. Recorded, because more than one TU gets to the same
                # header. With no record, the sibling rule adds it back on the next visit.
                dropped.add(tu)
                if tu in srcs:
                    srcs.remove(tu)
                continue
            for h in headers:
                c = h[:-2] + ".c"
                if not os.path.isfile(os.path.join(ROOT, c)):
                    continue
                for tu2 in [c] + _siblings_of(h):
                    if tu2 not in srcs and tu2 not in dropped:
                        srcs.append(tu2)
                        pending.append(tu2)
        if failed is not None:
            print("[%d/%d] %-30s SCAN FAILED" % (i, len(names), name))
            if a.verbose:
                print(failed)
            continue
        incs, defs = host_flags(e)
        out_dir = os.path.join(ROOT, ".pio", "bench")
        os.makedirs(out_dir, exist_ok=True)
        index = symbol_index()
        n_headers = len(srcs)
        srcs, missing = symbol_closure(cc, e, incs, defs, srcs, out_dir, name, index)
        srcs.sort()
        resolved[name] = srcs
        extra = (" (+%d by symbol)" % (len(srcs) - n_headers)) if len(srcs) > n_headers else ""
        print("[%d/%d] %-30s %d sources%s" % (i, len(names), name, len(srcs), extra))
        if missing:
            print("   %d symbol(s) nothing under src/ defines: %s" % (len(missing), ", ".join(missing[:8])))
    if a.dry_run:
        return 0
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the bench table lock")
        return 1
    try:
        text, before = read_table(TABLE)
        expect = {}
        changed = set()
        for name, srcs in resolved.items():
            entry = json.loads(json.dumps(before["envs"][name]))
            if entry.get("src") == srcs:
                continue
            entry["src"] = srcs
            text = splice_replace(text, name, entry)
            expect[name] = entry
            changed.add(name)
        if not changed:
            print("no src lists changed")
            return 0
        rc = write_verified(TABLE, text, before, changed, expect)
        if rc == 0:
            print("filled src for %d bench(es)" % len(changed))
        return rc
    finally:
        lock_release(lock)


# ---------------------------------------------------------------------------
# run / flash
# ---------------------------------------------------------------------------


def host_arm_archive(cc, entry, incs, defs, outdir, name):
    """Compile ::HOST_ARMS under this bench's flags into one archive; its path, or (None, error)."""
    ar = shutil.which("ar")
    if not ar:
        return None, "no ar on PATH"
    objdir = os.path.join(outdir, "arms", name)
    os.makedirs(objdir, exist_ok=True)
    objs = []
    for src in HOST_ARMS:
        obj = os.path.join(objdir, os.path.basename(src)[:-2] + ".o")
        cmd = [cc, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O2", "-c"] + defs + incs + [src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            return None, r.stderr.strip()
        objs.append(obj)
    lib = os.path.join(objdir, "libhostarms.a")
    if os.path.isfile(lib):
        os.remove(lib)
    r = subprocess.run([ar, "rcs", lib] + objs, capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        return None, r.stderr.strip()
    return lib, None


def project_defines(entry):
    """The compile definitions that the CMakeLists.txt of this bench gives to the whole build."""
    with open(os.path.join(bench_dir(entry), "CMakeLists.txt"), "r", encoding="utf-8") as fh:
        text = fh.read()
    found = re.search(r"^add_compile_definitions\((.*?)^\)", text, re.M | re.S)
    return [line.strip() for line in found.group(1).splitlines() if line.strip()] if found else []


# A warning of these kinds is a call that the library does not have, or a call with the wrong arguments.
CHECK_ERRORS = ["implicit-function-declaration", "unused-value", "int-conversion", "incompatible-pointer-types"]


def _symbols(obj, which):
    """The names that @p obj defines, or the names that it takes from another file, as nm gives them."""
    done = subprocess.run(["nm", which, obj], capture_output=True, text=True, cwd=ROOT)
    return {line.split()[-1] for line in done.stdout.splitlines() if line.strip()}


def absent_calls(cmd, main_o):
    """Each function of src/ that the bench calls, and that no file of src/ has with the switches of this bench."""
    index = symbol_index()
    needs = {}
    for name in _symbols(main_o, "-u"):
        if name in index:
            needs.setdefault(index[name], set()).add(name)
    absent = []
    for at, (src, names) in enumerate(sorted(needs.items())):
        obj = "%s.%d.o" % (main_o[:-2], at)
        done = subprocess.run(cmd + ["-c", src, "-o", obj], capture_output=True, text=True, cwd=ROOT)
        if done.returncode:
            absent += [line for line in done.stderr.splitlines() if "error" in line]
            continue
        has = _symbols(obj, "--defined-only")
        absent += ["%s has no %s with these switches" % (src, name) for name in sorted(names - has)]
    return absent


def check_one(cc, entry):
    """What is wrong with one bench: the errors of the compiler, each function that is not in the library, and each
    switch that only one build file has."""
    incs, defs = host_flags(entry)
    main_c = os.path.relpath(os.path.join(bench_dir(entry), "main", "main.c"), ROOT).replace("\\", "/")
    out = os.path.join(ROOT, "build", "bench_check")
    os.makedirs(out, exist_ok=True)
    main_o = os.path.join(out, entry["path"].replace("/", "_") + ".o")
    # The optimizer removes each table of functions that the bench does not use. Thus the object names only the calls.
    cmd = [cc, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O1"] + defs + incs
    strict = ["-Werror=" + one for one in CHECK_ERRORS]
    done = subprocess.run(cmd + strict + ["-c", main_c, "-o", main_o], capture_output=True, text=True, cwd=ROOT)
    if done.returncode:
        wrong = [line for line in done.stderr.splitlines() if "error" in line]
    else:
        wrong = absent_calls(cmd, main_o)
    matrix = {flag[2:] for flag in entry.get("flags", []) if flag.startswith("-D")}
    project = set(project_defines(entry))
    wrong += ["only bench_matrix.json has " + flag for flag in sorted(matrix - project)]
    wrong += ["only CMakeLists.txt has " + flag for flag in sorted(project - matrix)]
    return wrong


def cmd_check(a):
    """Compile the main.c of each bench, and find each function that it calls in the library."""
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("no gcc on PATH")
        return 1
    envs = load()
    names = a.benches or list(envs)
    known = [name for name in names if name in envs]
    for name in names:
        if name not in envs:
            print("unknown bench:", name)
    failed = len(names) - len(known)
    symbol_index()  # one time, before the threads read it
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, wrong in zip(known, pool.map(lambda name: check_one(cc, envs[name]), known)):
            failed += bool(wrong)
            for line in wrong:
                print("%s: %s" % (name, line))
    print("%d/%d benches are correct" % (len(names) - failed, len(names)))
    return 1 if failed else 0


def cmd_run(a):
    """Build each bench against the host branch of the platform and run one pass."""
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("no gcc on PATH")
        return 1
    envs = load()
    names = a.benches or list(envs)
    outdir = os.path.join(ROOT, ".pio", "bench")
    os.makedirs(outdir, exist_ok=True)
    failed = []
    for i, name in enumerate(names, 1):
        e = envs.get(name)
        if not e:
            print("unknown bench:", name)
            failed.append(name)
            continue
        if not e.get("src"):
            print("[%d/%d] %-30s NO SRC (run: bench.py deps %s)" % (i, len(names), name, name))
            failed.append(name)
            continue
        incs, defs = host_flags(e)
        # 'host' leaves both rates unstated. Thus the counter belongs to the host CPU. The bench measures it one time,
        # and reports against it, with the host at full speed. A number pins the reported rate, to compare a host figure
        # with the figure of a part.
        if str(getattr(a, "mhz", "host")).lower() != "host":
            defs += ["-DPROTOCORE_HOST_CYCLE_MHZ=%du" % int(a.mhz), "-DDBENCH_CPU_MHZ=%du" % int(a.mhz)]
        main_c = os.path.relpath(os.path.join(bench_dir(e), "main", "main.c"), ROOT).replace("\\", "/")
        exe = os.path.join(outdir, name + ".exe")
        lib, err = host_arm_archive(cc, e, incs, defs, outdir, name)
        if lib is None:
            print("[%d/%d] %-30s HOST ARMS FAILED" % (i, len(names), name))
            if a.verbose:
                print(err)
            failed.append(name)
            continue
        cmd = (
            [cc, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O2"]
            + defs
            + incs
            + [main_c]
            + e["src"]
            + [lib, "-o", exe, "-lm"]
        )
        b = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if b.returncode != 0:
            print("[%d/%d] %-30s BUILD FAILED" % (i, len(names), name))
            if a.verbose:
                print(b.stderr.strip())
            failed.append(name)
            continue
        try:
            r = subprocess.run([exe], capture_output=True, text=True, cwd=ROOT, timeout=a.timeout)
        except subprocess.TimeoutExpired:
            print("[%d/%d] %-30s TIMEOUT" % (i, len(names), name))
            failed.append(name)
            continue
        print("[%d/%d] %s" % (i, len(names), name))
        for ln in r.stdout.splitlines():
            if ln.startswith("DB "):
                print("   " + ln[3:])
        if r.returncode != 0:
            failed.append(name)
    print("\n%d/%d benches ran" % (len(names) - len(failed), len(names)))
    if failed:
        print("failed: " + " ".join(failed))
    return 1 if failed else 0


def cmd_flash(a):
    """The device path: pio builds and uploads one bench project."""
    envs = load()
    e = envs.get(a.bench)
    if not e:
        print("unknown bench:", a.bench)
        return 1
    cmd = ["pio", "run", "-d", bench_dir(e)]
    if a.upload:
        cmd += ["-t", "upload"]
    if a.port:
        cmd += ["--upload-port", a.port]
    return subprocess.run(cmd, cwd=ROOT).returncode


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _subcommands(parser):
    """{name: subparser} for a parser's one subparser group."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def cmd_help(a):
    """Every command's own help in one call, or one command's.

    `-h` prints usage one level at a time. Thus a read of the whole surface needs one call per subcommand. This prints
    all of it.
    """
    subs = _subcommands(build_parser())
    if a.command:
        if a.command not in subs:
            print("no such command: %s (try `bench.py help`)" % a.command, file=sys.stderr)
            return 2
        subs[a.command].print_help()
        return 0
    print(__doc__.strip())
    for name in sorted(subs):
        print("\n" + "-" * 78)
        print("### bench.py %s" % name)
        print(subs[name].format_help().strip())
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="bench.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("help", help="every command's help in one call, or one command's")
    p.add_argument("command", nargs="?")
    p.set_defaults(fn=cmd_help)

    p = sub.add_parser("add", help="splice a new bench into the matrix")
    p.add_argument("name")
    p.add_argument("--after", required=True, help="bench to insert after")
    p.add_argument("--path", required=True, help="dir under test/performance_benching, e.g. services/southbound")
    # Attached form, one per flag: --flags=-DPROTOCORE_ENABLE_X=1 (a bare -D reads as an option).
    p.add_argument("--flags", action="append", default=[], metavar="=-DNAME=VALUE")
    p.add_argument("--src", nargs="*", default=[], help="repo-relative .c paths; bench.py deps fills these")
    p.add_argument("--desc", default="")
    p.set_defaults(fn=cmd_add)

    p = sub.add_parser("update", help="change an existing bench")
    p.add_argument("name")
    p.add_argument("--flags", action="append", default=[], metavar="=-DNAME=VALUE")
    p.add_argument("--drop-flags", action="append", default=[], dest="drop_flags", metavar="=-DNAME=VALUE")
    p.add_argument("--src", nargs="*", default=[])
    p.add_argument("--drop-src", nargs="*", default=[], dest="drop_src")
    p.add_argument("--desc", default=None)
    p.set_defaults(fn=cmd_update)

    p = sub.add_parser("rename", help="change a bench's name (a module that moved took it along)")
    p.add_argument("name")
    p.add_argument("to")
    p.set_defaults(fn=cmd_rename)

    p = sub.add_parser("gen", help="regenerate every bench project's platformio.ini")
    p.add_argument("--check", action="store_true", help="exit 1 if any is out of date (no write)")
    p.set_defaults(fn=cmd_gen)

    p = sub.add_parser("list", help="print the benches the matrix defines")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("deps", help="fill each bench's src list from the include closure of its main.c")
    p.add_argument("benches", nargs="*")
    p.add_argument("--dry-run", action="store_true", dest="dry_run")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_deps)

    p = sub.add_parser("check", help="compile the main.c of each bench, and compare its two build files")
    p.add_argument("benches", nargs="*")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("run", help="build and run benches on the host")
    p.add_argument("benches", nargs="*")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument(
        "--mhz",
        default="host",
        help="the clock the counts are reported against: 'host' (default) measures the host's own "
        "and runs all the way; a number pins that rate instead",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("flash", help="build (and optionally upload) one bench to a device")
    p.add_argument("bench")
    p.add_argument("--upload", action="store_true")
    p.add_argument("--port")
    p.set_defaults(fn=cmd_flash)
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
