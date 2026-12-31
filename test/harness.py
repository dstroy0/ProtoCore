#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""
harness.py - the single entry point for the native test matrix.

`run` IS CMAKE AND CTEST. Each test takes 0.06 s, and the build is incremental:

```
    harness.py run                  the whole matrix
    harness.py run native_telnet    one env, and every suite it runs
```

That is `tools/harness.py build cmake`, `cmake --build build/native -j -- -k 0`, then `ctest`. Those three
commands are the same steps, one at a time. Use them to read a build error:

```
    cmake --build build/native -j -- -k 0
```

The `-k 0` flag makes the build continue after a failure. Without it, the build stops at the first target
that fails, and the other targets stay hidden. THE FORM OF THE FLAG IS THE GENERATOR'S: ninja wants `-k 0`,
and make wants a bare `-k`. With the bare flag, ninja prints its usage, builds nothing, and reports no error.
`run` reads the generator from CMakeCache.txt, and picks the correct form.

BUILD WHAT YOU CHANGED, AND NOT THE MATRIX. A whole-matrix build takes minutes, and a small set of targets
takes seconds. While you iterate on a change, name the targets:

```
    cmake --build build/native -j --target native_sha384_kat native_x509_verify -- -k 0
    ctest --test-dir build/native -R "^(native_sha384_kat|native_x509_verify)$"
```

The full sweep is the ACCEPTANCE GATE at the end of a change. Run it one time, and not in the edit loop. Run
it when a shared header moves (protocore_config.h, buffer_sizing.h, feature_en_error.h), or when the change
is complete and needs proof.

READ THE MODULE BEFORE YOU WRITE THE TEST, AND READ IT BLIND FIRST:

```
    python tools/harness.py view read blind  src/crypto/hash/sha256/sha256.h
    python tools/harness.py view read code   src/crypto/hash/sha256/sha256.h
    python tools/harness.py view read claims src/crypto/hash/sha256/sha256.h
```

Use that order. `blind` removes each comment AND replaces each name that this project chose. Thus you read
the code for what it DOES, and not for its names. A suite that you write after you read a doc block asserts
the doc block. It then passes against code that does a different thing. Assume nothing: a name is a claim,
and nothing checks that claim.

`claims` is LAST. It pairs each comment with the line below it. Thus you compare the prose with its subject,
and you do not take it on trust.

A TEST THAT ASSERTS A REMOVED CONTRACT IS THE STALE HALF OF THE CHANGE. When a suite fails because src/ no
longer does a thing, find the change that removed it in git log. Do this before you change src/ back. For
example, a borrow is never null, and src/ has no `if (!work)` branch. A case that asserts the refusal of a
null borrow is then stale. Delete that case, and do not restore the dead branches.

`run --direct` compiles each env alone, and does not read the CMake. Thus one env through it costs more than
a build and a run of the whole matrix. The --debug, --coverage and --report-out flags imply it, because each
reads the build or the Unity output of one env.

A HWCAP NEVER GOES OUT OF AN ENV. An unresolved symbol that a ports/<port>/ arm defines means
that the CAP IS OFF. Turn it on, and build that arm. Do not swap in the src/ports/portable half, and do not drop
the hal source or the flag. If you do, the env passes, the tests of the hardware arm stop, and nothing reports
it. A hw arm in src/ MOVES to ports/<port>/, under a guard, and stays in the tree.

THE HOST DRIVES EVERYTHING, AND BOTH ARMS. The halves are mutually exclusive. Thus one env cannot hold both.
Give each half its own env, with the same suite in both `tests` lists:

```
    harness.py env add native_x_sw --after native_x --clone native_x
    harness.py env update native_x_sw --drop-src <host arm> --src <portable arm> \
        --drop-flags=-DPROTOCORE_HAS_HW_X=1 --flags=-DPROTOCORE_HAS_HW_X=0
```

Audit the change before you finish. Each hit must be a path rename, and not a removal:

```
    git diff test/test_matrix.json | grep "^-" | grep -iE "hal/|_hw|HW_"
```

Each operation of the harness is a subcommand here. Thus `harness.py -h` is the whole surface:

```
  env add       splice a new env into test/test_matrix.json
  env update    change the flags / src / tests / extra_scripts of an env (adds; --drop-* removes)
  env addsrc    add the same deps to EVERY env that builds a given .c
  env addflag   add the same flags to EVERY env that builds a given .c (how to wire a gate)
  env gen       regenerate the generated block of platformio.ini from the matrix
  env select    map changed files to the envs they affect
  env list      print the envs the matrix defines
  env deps      rebuild test/dep_graph.json from the compiler include closure

  run           build the matrix with CMake and run it with ctest; --direct compiles here instead
  bare          cross-compile the core, and boot it on the part under QEMU
  bench         the microbenchmark matrix
  runners gen   the bridge to Unity's generate_test_runner.rb: what makes a suite runnable
  keys ensure   put the SSH test host key in place
  readme gen    refresh the generated sections of test/README.md
  report merge  overlay a partial TEST_REPORT.md onto the committed one
  report stable print TEST_REPORT.md with per-run timing blanked out
```

TO WRITE A TEST, do these four steps, all of them here:

```
  1. write test/<mirror>/test_<name>/test_<name>.c - file-scope `void test_<case>(void)`
     functions plus setUp/tearDown. The mirror path is that of the module: src/a/b/c.c has its
     test in test/unit/src/a/b/test_c/, and `env add` refuses a suite in another place.
  2. harness.py runners gen <suite dir>   -> Unity's generator writes unity_runner.c beside it
  3. harness.py env add <env> --after <anchor> --src <the .c files it needs>
  4. harness.py run <env>
```

Step 2 is the important step. Unity's generator registers only `void test_*` functions. A function that it
does not register is not an error to it, and the suite passes without that case. `runners gen` names each
such function. Thus the silence does not hide it.

Step 3 also wires the pre-build hook (extra_scripts: pre:test/gen_test_runners.py). Thus step 2 runs again on
each build.

A DRIVER FOR A PART ON A BUS needs a device model, and not primed bytes. The directory
test/core_setup/hal/host/devices/ holds a device model for each part. Each model comes from the datasheet of
its part, with the section beside each constant. The host bus reads the model by its address:

```
    #include "devices/ads1115_device.h"
    static protocore_ads1115_dev s_part;
    protocore_ads1115_dev_place(&s_part, PROTOCORE_ADS1115_I2C_ADDR); // resets it, puts it on the bus
    s_part.ain_uv[0] = 1000000;                                      // 1.000 V on AIN0
```

The driver then makes its own transfers, and the model answers them with its own arithmetic. Thus a read is
the response of the part to the writes, and not a queue in transfer order. The call
protocore_bus_host_preload still works for a part with no model. A model that you attach takes precedence for
that address. The call protocore_bus_host_detach_all() empties the table.

Each test activity starts here. `bare` and `bench` are separate matrices in their own files (test/bare.py,
test/performance_benching/bench.py), because they answer different questions. But you do not run them
directly, and this file is the single entry point. Thus you learn only one way to drive the tests. `harness.py
bare help` and `harness.py bench help` give their full surfaces.

`verify` builds an env with every toolchain of the host, and compares behavior, IR, lowering and disassembly. Each
toolchain must give the same cases. test/verify/verify.py does the work:

```
    harness.py verify native_crc --no-ghidra
    harness.py verify --module src/shared/crc/crc.c
```

NEVER WRITE test/test_matrix.json WITH json.dump. Not from a script, not one time, and not for "only this one
field". A whole-file render is valid JSON, but it reformats all the envs. Thus the diff no longer shows what
changed, and a reviewer cannot see the env that did. No case needs that, and no flag to json.dump prevents it.

Change it through a subcommand. `env update` ADDS to flags / src / tests, and its --drop-* twins remove. `env
addsrc` adds one set of deps to each env that builds a file. `env add` and `env remove` splice a whole env in
or out. If no subcommand does the change that you need, ADD ONE here next to these. That costs less than a
script, and the next user gets it too.

A script that must change the table imports this module. It calls splice_replace / splice_after /
splice_remove, and then write_verified. The write_verified call parses the table again, and refuses a write
that moves an env that the script did not name. Those five functions are the whole supported surface.

The matrix is the single source of truth. Each change takes the lock of the table, and splices text. Thus the
file keeps its format. The change then parses the table again, to prove that no other env moved.

THE BUILD IS CMAKE FROM A GENERATOR. The tree src/ has one CMakeLists.txt for each module directory. The test/
tree has one target and one ctest for each env. The tools/harness.py script writes both (build modules / build
cmake). They say "GENERATED ... Do not edit", and they mean it: change the generator.

```
    cmake -S test -B build/native && cmake --build build/native -j && ctest --test-dir build/native
```

`run` regenerates that CMake first. Thus to add an env, run `env add` and then `run`. No other step is necessary. `run
--direct` compiles here: it reads test_matrix.json and calls gcc itself. Thus it does not use the CMake, and it
does not prove that the CMake builds.
"""

import argparse
import concurrent.futures
import errno
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools import findroot  # noqa: E402

ROOT = findroot.root()
INI = findroot.at("platformio.ini")
TABLE = findroot.at("test", "test_matrix.json")
DEP_GRAPH = findroot.at("test", "dep_graph.json")

BEGIN = "; >>> GENERATED TEST ENVS - do not edit below; edit test/test_matrix.json and run test/harness.py env gen >>>"
END = "; <<< END GENERATED TEST ENVS <<<"

LOCK_TIMEOUT_S = 120.0  # a writer that cannot get in by then reports rather than racing
LOCK_STALE_S = 300.0  # a lock older than this belonged to a run that died
LOCK_POLL_S = 0.05


# ---------------------------------------------------------------------------
# table locking
# ---------------------------------------------------------------------------


def lock_acquire(table):
    """Take the table's lock, or report why not. O_EXCL is the atomic part on both platforms."""
    lock = str(table) + ".lock"
    deadline = time.time() + LOCK_TIMEOUT_S
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return lock
        except OSError as e:
            if e.errno != errno.EEXIST:
                raise
        try:
            if time.time() - os.path.getmtime(lock) > LOCK_STALE_S:
                os.unlink(lock)  # the holder is gone; take it on the next pass
                continue
        except OSError:
            continue  # it vanished between the test and the stat: retry
        if time.time() > deadline:
            return None
        time.sleep(LOCK_POLL_S)


def lock_release(lock):
    try:
        os.unlink(lock)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# text splices: the step edits the table as text. Thus a write is a minimal diff
# ---------------------------------------------------------------------------


def env_span(text, name):
    """(pad, key_start, close) for an env: its indent, the index of its opening quote, and the index of the close brace
    of its object.

    The brace scan steps over string literals. A desc is free text and several carry a lone brace
    ("'[' vs '{'"), which a counter that reads every character would take for structure.
    """
    m = re.search(r'^([ \t]*)"%s"\s*:\s*\{' % re.escape(name), text, re.M)
    if not m:
        raise KeyError(name)
    depth = 0
    start = m.start() + len(m.group(1))
    i = text.index("{", m.start())
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return m.group(1), start, i
        i += 1
    raise KeyError(name)


def reindent(block, pad):
    return "\n".join(pad + l[2:] if l.startswith("  ") else pad + l.strip() for l in block.split("\n"))


def unescape_flag(f):
    """Drop the `=` a caller prefixes so argparse does not read `-DNAME=1` as an option.

    The metavar says `=-DNAME=VALUE`, and the prefix is only for argparse. If the table keeps it, the prefix becomes a
    part of the flag. The compiler then gets `=-DNAME=1`, and reads it as a file name. The define then does not occur.
    The env compiles and passes, but it builds the wrong arm, and nothing reports it.
    """
    return f[1:] if f.startswith("=-") else f


def splice_after(text, anchor, name, entry):
    """Insert entry as text directly after the anchor env's closing brace."""
    pad, _, close = env_span(text, anchor)
    block = json.dumps({name: entry}, indent=2)[1:-1].rstrip()
    return text[: close + 1] + ",\n" + reindent(block, pad) + text[close + 1 :]


def splice_replace(text, name, entry):
    """Replace an env's whole `"name": {...}` in place, rendered at the indent it already sits at.

    The same render as splice_after. Thus an updated env and a new env have the same indent. The step drops the leading
    pad, because the text before key_start already has it.
    """
    pad, key_start, close = env_span(text, name)
    block = json.dumps({name: entry}, indent=2)[1:-1].rstrip()
    return text[:key_start] + reindent(block, pad).lstrip() + text[close + 1 :]


def splice_remove(text, name):
    """Cut the whole `"name": {...}` of an env out, with the one comma that joins it to its neighbors.

    The comma is after the close brace for every env but the last, where it is before the key. If the step removes the
    wrong comma, or no comma, the table does not parse.
    """
    _, key_start, close = env_span(text, name)
    end = close + 1
    tail = text[end:]
    lead = len(tail) - len(tail.lstrip(" \t\r\n"))
    if tail[lead : lead + 1] == ",":
        end += lead + 1  # not the last env: take the comma that follows it
        while end < len(text) and text[end] in " \t":
            end += 1
        if text[end : end + 1] == "\n":
            end += 1
        return text[:key_start] + text[end:]
    head = text[:key_start]
    cut = len(head.rstrip(" \t\r\n"))
    if head[cut - 1 : cut] == ",":
        cut -= 1  # the last env: take the comma that preceded it
    return text[:cut] + text[end:]


def read_table(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    return text, json.loads(text)


def write_verified(path, text, before, changed, expect):
    """Write only if the reparsed table matches `expect` for `changed`, and has no other change."""
    after = json.loads(text)
    for name, want in expect.items():
        if after["envs"].get(name) != want:
            print("the spliced env did not round-trip:", name)
            return 1
    for k in before["envs"]:
        if k in changed:
            continue
        if before["envs"][k] != after["envs"].get(k):
            print("collateral change in", k)
            return 1
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return 0


# ---------------------------------------------------------------------------
# env add / update
# ---------------------------------------------------------------------------


def module_path(src_path):
    """Where a src entry actually is. A first segment naming a directory beside src/ and not
    inside it (test/core_setup/, include/) is already repo-relative; anything else is src-relative."""
    p = src_path.replace("\\", "/")
    head = p.split("/", 1)[0]
    if not os.path.isdir(os.path.join(ROOT, "src", head)) and os.path.isdir(os.path.join(ROOT, head)):
        return p
    return "src/" + p


def mirror_dir(src_path):
    """The test directory that mirrors a module: src/a/b/c.c -> unit/src/a/b."""
    return "unit/" + os.path.dirname(module_path(src_path))


def resolve_tests(tests, src):
    """Derive the suite path from the module under test, or check the given one mirrors it."""
    if not src:
        return tests, None
    want = mirror_dir(src[0])
    if not tests:
        stem = os.path.basename(src[0])[:-2]  # drop the .c
        return ["%s/test_%s" % (want, stem)], None
    for t in tests:
        got = t.rstrip("/").rsplit("/", 1)[0]
        if got != want:
            return None, (
                "suite %s does not mirror %s\n"
                "  the module is %s, so the suite belongs in test/%s/<test_name>"
                % (t, src[0], module_path(src[0]), want)
            )
    return tests, None


HWCAP_REFUSAL = """update of %s refused: this drops a capability arm and puts nothing in its place.

  %s

A capability is two mutually exclusive arms: ports/<port>/ under
PROTOCORE_HAS_HW_<X>, and src/ports/portable/ under !PROTOCORE_HAS_HW_<X>. Both ship, and
the host drives BOTH. An env with neither arm still links and passes. But the arm that the hardware
runs then has no test, and nothing reports it.

An unresolved symbol that a hal arm defines means that the CAP IS OFF. Turn it on and build that
arm. Do not swap in the other half.

To cover the other arm, give it its OWN env, and keep this env as it is:

```
  harness.py env add <name>_sw --after <name> --clone <name>
  harness.py env update <name>_sw --drop-src <hal arm> --src <other arm> \\
      --drop-flags=-DPROTOCORE_HAS_HW_<X>=1 --flags=-DPROTOCORE_HAS_HW_<X>=0
```

That second call drops one arm and adds the other IN THE SAME CALL. That is a swap, and not a
removal. The twin env above gets its arm in this way."""


def hal_arm(path):
    """The arm a src entry names, or None. `+<ports/host/x.c>` -> host, `+<test/core_setup/hal/host/x.c>` -> host."""
    m = re.search(r"(?:ports|test/core_setup/hal)/(host|portable|esp)/", path.replace("\\", "/"))
    return m.group(1) if m else None


def hwcap_orphaned(before, after, inherited=()):
    """Lines that name each hal file that the edit removes with no arm in its place.

    A swap, with one arm out and another in, is the correct edit, and reports nothing. A bare removal leaves the env
    with no arm. That env then passes, and its arm has no test.

    `inherited` is what the base of the env already has. An env that EXTENDS another gets the sources of the base
    through the ini. Thus a drop of its own copy of an arm from the base loses nothing. check_test_matrix reports a kept
    copy as redundant. With a source in both places, a change to the base no longer changes the child. Without this, the
    two guards contradict each other: one refuses the edit that the other requires.
    """
    was = {s for s in before.get("src", []) if hal_arm(s)}
    now = {s for s in after.get("src", []) if hal_arm(s)}
    gone = was - now
    if not gone:
        return []
    # `platform` is the per-env host seam every env carries, not a capability's arm.
    gone = {g for g in gone if "_platform.c" not in g}
    gone = {g for g in gone if g not in inherited}
    if not gone or (now - was):
        return []
    return sorted("dropped: %s" % g for g in gone)


def inherited_src(envs, entry):
    """Every source that the base chain of the env supplies, in the `+<path>` form of the matrix."""
    out, seen = set(), set()
    base = (entry or {}).get("base") or ""
    while base:
        name = base.split(":", 1)[1] if ":" in base else base
        if name in seen or name not in envs:
            break
        seen.add(name)
        out.update(envs[name].get("src", []))
        base = envs[name].get("base") or ""
    return out


def src_filter(p):
    """A path in the src form of the matrix, from each form that it can arrive in.

    The matrix writes a source as `+<path>`, and a caller reading the matrix passes it back already
    written that way. Wrapping that a second time gives `+<+<path>>`, which matches no file and is
    only found when the link fails.
    """
    p = p.strip()
    return p if p.startswith(("+<", "-<")) else "+<%s>" % p


def cmd_env_add(a):
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the table lock within %.0fs" % LOCK_TIMEOUT_S)
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        if a.name in envs:
            print("env already present:", a.name)
            return 1
        if a.after not in envs:
            print("anchor env not found:", a.after)
            return 1
        tests, why = resolve_tests(a.tests, a.src)
        if why:
            print(why)
            return 1
        if a.base and a.clone:
            print("--base and --clone are alternatives: extend a stack, or copy one env's src")
            return 1
        if a.base and a.base.replace("env:", "") not in envs:
            print("base env not found:", a.base)
            return 1
        src = list(envs[a.clone]["src"]) if a.clone else (["-<*>"] if a.only else [])
        flags = list(envs[a.clone].get("flags", [])) if a.clone else []
        src += [p for p in (src_filter(x) for x in a.src) if p not in src]
        flags += [f for f in (unescape_flag(x) for x in a.flags) if f not in flags]
        # A --base env EXTENDS a stack. It gets the flags and the build_src_filter of the stack through platformio. Thus
        # it states only what it adds. A copy of the src of the stack (--clone) loses the ini-level inheritance that the
        # children of the stack need.
        entry = {"desc": a.desc}
        if a.base:
            entry["base"] = a.base if a.base.startswith("env:") else "env:" + a.base
        if flags or not a.base:
            entry["flags"] = flags
        if src or not a.base:
            entry["src"] = src
        entry["tests"] = list(tests)
        if a.extra_scripts:
            entry["extra_scripts"] = list(a.extra_scripts)
        text = splice_after(text, a.after, a.name, entry)
        rc = write_verified(TABLE, text, before, {a.name}, {a.name: entry})
        if rc == 0:
            print("added %s (%d src entries); run: harness.py env gen" % (a.name, len(src)))
        return rc
    finally:
        lock_release(lock)


def cmd_env_update(a):
    """Change an env that is already in the matrix. Every list option adds, unless its --drop- twin removes."""
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the table lock within %.0fs" % LOCK_TIMEOUT_S)
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        if a.name not in envs:
            print("env not found:", a.name)
            return 1
        entry = json.loads(json.dumps(envs[a.name]))  # a copy the splice is verified against

        def merge(key, add, drop, wrap=None):
            cur = list(entry.get(key, []))
            for v in drop:
                v = wrap(v) if wrap else v
                if v in cur:
                    cur.remove(v)
                else:
                    print("not present in %s.%s: %s" % (a.name, key, v))
            for v in add:
                v = wrap(v) if wrap else v
                if v not in cur:
                    cur.append(v)
            if cur or key in entry:
                entry[key] = cur

        merge("flags", a.flags, a.drop_flags, wrap=unescape_flag)
        merge("src", a.src, a.drop_src, wrap=src_filter)
        merge("tests", a.tests, a.drop_tests)
        merge("extra_scripts", a.extra_scripts, a.drop_extra_scripts)
        left = hwcap_orphaned(envs[a.name], entry, inherited_src(envs, entry))
        if left:
            print(HWCAP_REFUSAL % (a.name, "\n  ".join(left)))
            return 1
        if a.desc is not None:
            entry["desc"] = a.desc
        if a.base is not None:
            if a.base == "":
                entry.pop("base", None)  # stand alone again
            else:
                if a.base not in envs:
                    print("base env not found:", a.base)
                    return 1
                entry["base"] = "env:" + a.base
        if entry == envs[a.name]:
            print("no change:", a.name)
            return 0
        text = splice_replace(text, a.name, entry)
        rc = write_verified(TABLE, text, before, {a.name}, {a.name: entry})
        if rc == 0:
            print("updated %s; run: harness.py env gen" % a.name)
        return rc
    finally:
        lock_release(lock)


def cmd_env_addsrc(a):
    """Add the same deps to every env that already builds a given .c.

    A module that starts to take a borrow calls into the pool, and the pool calls into the arena and the platform. Thus
    every env that builds it needs those three, all at one time. This subcommand adds them. A change by hand across many
    envs leads to a script that rewrites the whole table.
    """
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the table lock within %.0fs" % LOCK_TIMEOUT_S)
        return 1
    try:
        text, before = read_table(TABLE)
        changed, expect = set(), {}
        for name, e in before["envs"].items():
            src = e.get("src")
            if not src or not any(a.builds in x for x in src):
                continue
            add = [src_filter(d) for d in a.dep]
            add = [x for x in add if x not in src]
            if not add:
                continue
            entry = json.loads(json.dumps(e))
            entry["src"] = src + add
            text = splice_replace(text, name, entry)
            changed.add(name)
            expect[name] = entry
            print("%-40s + %s" % (name, ", ".join(x[2:-1] for x in add)))
        if not changed:
            print("no env builds %s that is missing those deps" % a.builds)
            return 0
        rc = write_verified(TABLE, text, before, changed, expect)
        if rc == 0:
            print("\n%d envs updated; run: harness.py env gen" % len(changed))
        return rc
    finally:
        lock_release(lock)


def cmd_env_addflag(a):
    """Add the same flags to every env that already builds a given .c.

    This operation gives a module its enable gate. The header wraps in PROTOCORE_ENABLE_<X>, which is off by default.
    Thus every env that compiles the module, and does not name the flag, must start to name it. A change by hand across
    many envs leads to a script that rewrites the whole table.
    """
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the table lock within %.0fs" % LOCK_TIMEOUT_S)
        return 1
    try:
        text, before = read_table(TABLE)
        changed, expect = set(), {}
        for name, e in before["envs"].items():
            src = e.get("src")
            if not src or not any(a.builds in x for x in src):
                continue
            flags = list(e.get("flags", []))
            add = [f for f in (unescape_flag(x) for x in a.flag) if f not in flags]
            if not add:
                continue
            entry = json.loads(json.dumps(e))
            entry["flags"] = flags + add
            text = splice_replace(text, name, entry)
            changed.add(name)
            expect[name] = entry
            print("%-40s + %s" % (name, ", ".join(add)))
        if not changed:
            print("no env builds %s that is missing those flags" % a.builds)
            return 0
        rc = write_verified(TABLE, text, before, changed, expect)
        if rc == 0:
            print("\n%d envs updated; run: harness.py env gen" % len(changed))
        return rc
    finally:
        lock_release(lock)


def cmd_env_remove(a):
    """Cut an env out of the matrix. Its tests stay, and they run in each other env that names them. If no other env
    names its tests, the env takes its coverage with it. The step then refuses, unless --force."""
    lock = lock_acquire(TABLE)
    if not lock:
        print("could not take the table lock within %.0fs" % LOCK_TIMEOUT_S)
        return 1
    try:
        text, before = read_table(TABLE)
        envs = before["envs"]
        missing = [n for n in a.name if n not in envs]
        if missing:
            print("env not found:", " ".join(missing))
            return 1
        if len(envs) - len(set(a.name)) < 1:
            print("refusing to empty the table")
            return 1
        kept = {n: e for n, e in envs.items() if n not in set(a.name)}
        still_run = set()
        for e in kept.values():
            still_run.update(e.get("tests") or [])
        orphaned = []
        for n in set(a.name):
            for t in envs[n].get("tests") or []:
                if t not in still_run:
                    orphaned.append("%s (only in %s)" % (t, n))
        if orphaned and not a.force:
            print("these suites would stop running - name them in another env first, or pass --force:")
            for o in sorted(set(orphaned)):
                print("   ", o)
            return 1
        if a.verbose:
            # Where each suite still runs after these envs go. A removal is safe only because another env names the same
            # suite. Thus the step prints those envs, and not a count.
            covers = {}
            for n, e in kept.items():
                for t in e.get("tests") or []:
                    covers.setdefault(t, []).append(n)
            for n in sorted(set(a.name)):
                tests = envs[n].get("tests") or []
                print("%s (%d suite%s)" % (n, len(tests), "" if len(tests) == 1 else "s"))
                for t in tests:
                    where = covers.get(t) or []
                    print("    %-52s %s" % (t, ("still in: " + ", ".join(sorted(where))) if where else "NOWHERE ELSE"))
        for n in set(a.name):
            text = splice_remove(text, n)
        left = [n for n in set(a.name) if n in json.loads(text)["envs"]]
        if left:
            print("still present after the splice:", " ".join(left))
            return 1
        rc = write_verified(TABLE, text, before, set(a.name), {})
        if rc == 0:
            print("removed %d env(s); run: harness.py env gen" % len(set(a.name)))
        return rc
    finally:
        lock_release(lock)


# ---------------------------------------------------------------------------
# env gen: platformio.ini from the matrix
# ---------------------------------------------------------------------------


def render_block(table):
    """The generated region of platformio.ini - now empty of native envs.

    test/CMakeLists.txt builds and runs every native env in test_matrix.json, and that file comes from the same table. A
    section here for each env gives a second build system for the same tests. Its `+<...>` source filters then repeat
    the dependencies that the module declarations state, and a person must keep them in step.

    PlatformIO still builds the board target, and `pio ci` compiles the examples with it. Thus the region stays, but it
    has nothing that CMake already covers.
    """
    envs = table["envs"]
    bases = frozenset(n for n, e in envs.items() if not e.get("tests"))
    return (
        "\n".join(
            [
                BEGIN,
                "; Native envs are defined in test/test_matrix.json and BUILT BY CMAKE " "(test/CMakeLists.txt).",
                "; "
                + str(len(envs) - len(bases))
                + " native envs and "
                + str(len(bases))
                + " stack bases live there; none of them are rendered here.",
                ";",
                "; PlatformIO builds the board target and compiles the examples (pio ci). It does not",
                "; build the host test suite, so it does not need a section per suite.",
                END,
            ]
        )
        + "\n"
    )


def strip_native_base(head):
    """Drop a [native_base] left in the head; render_block emits it now."""
    lines = head.split("\n")
    out = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == "[native_base]":
            while out and (out[-1].strip() == "" or out[-1].lstrip().startswith(";")):
                out.pop()  # its own comment header goes with it
            i += 1
            while i < len(lines) and not lines[i].startswith("["):
                i += 1
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def split_head(text):
    """Return the static head (everything above the generated region)."""
    if BEGIN in text:
        return strip_native_base(text.split(BEGIN, 1)[0]).rstrip("\n") + "\n\n"
    lines = text.split("\n")
    first = next((i for i, l in enumerate(lines) if l.startswith("[env:native")), len(lines))
    j = first
    while j > 0 and (lines[j - 1].strip() == "" or lines[j - 1].lstrip().startswith(";")):
        j -= 1
    return "\n".join(lines[:j]).rstrip("\n") + "\n\n"


def cmd_env_gen(a):
    with open(TABLE, encoding="utf-8") as f:
        table = json.load(f)
    with open(INI, encoding="utf-8") as f:
        cur = f.read()
    new = split_head(cur) + render_block(table)
    if a.check:
        if cur != new:
            print("platformio.ini is out of date; run: harness.py env gen", file=sys.stderr)
            return 1
        print("platformio.ini is up to date.")
        return 0
    with open(INI, "w", encoding="utf-8", newline="\n") as f:
        f.write(new)
    print("platformio.ini: native envs are CMake's; %d in the matrix, none rendered here" % len(table["envs"]))
    return 0


def cmd_env_list(a):
    with open(TABLE, encoding="utf-8") as f:
        envs = json.load(f)["envs"]
    for name, e in envs.items():
        if a.bases_only and e.get("tests"):
            continue
        if a.targets_only and not e.get("tests"):
            continue
        if a.verbose:
            print(
                "%-32s %2d flags %3d src %s"
                % (name, len(e.get("flags", [])), len(e.get("src", [])), " ".join(e.get("tests", [])))
            )
        else:
            print(name)
    return 0


# ---------------------------------------------------------------------------
# env select: changed files -> affected envs
# ---------------------------------------------------------------------------

FULL_FRACTION = 0.9
NEVER_SELECT = {"native_pentest", "native_codeql"}
ADDITIVE_SAFE = {"src/protocore_config.h", "test/test_matrix.json", "platformio.ini"}
FORCE_FULL_EXACT = {
    "platformio.ini",
    "test/test_matrix.json",
    "test/harness.py",
    "sonar-project.properties",
    "library.json",
    "library.properties",
}
FORCE_FULL_PREFIX = (
    "tools/",
    ".github/workflows/",
    # The ports, and the test doubles of the host: every native env resolves its platform here.
    "src/ports/",
    "test/core_setup/",
    "test/support/",
    "test/fixtures/",
    "test/servers/",
)
IGNORE_PREFIX = ("docs/", "examples/", ".vscode/", ".github/ISSUE_TEMPLATE/")
IGNORE_EXACT = {
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    ".gitignore",
    ".clang-format",
    ".prettierignore",
    ".editorconfig",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "test/TEST_REPORT.md",
    "test/coverage.xml",
    "test/dep_graph.json",
}


def matrix_envs(table_path):
    """Return {env: {"src": [globs], "tests": [dirs], "flags": [str]}} for every env in the matrix.

    The matrix is the only place that defines a native env. CMake builds from it, and platformio.ini has no section for
    each env. The step folds in the base chain of each env, base first. Thus a stack base gives its sources and flags to
    the envs that extend it. Without that, a direct compile builds the suite against nothing, and the link does not find
    the namespaces of the suite.

    The step expands a `${env:NAME.build_src_filter}` entry to the filter of that env, as gen_cmake.py does. The result
    also has the stack bases, with no tests.
    """
    with open(table_path, encoding="utf-8") as fh:
        table = json.load(fh)["envs"]

    def expand(globs, seen):
        out = []
        for g in globs:
            m = g.strip()
            if m.startswith("${env:") and m.endswith(".build_src_filter}"):
                other = m[len("${env:") : -len(".build_src_filter}")]
                if other in seen or other not in table:
                    continue
                seen.add(other)
                out += expand(inherited(table, other, "src"), seen)
                continue
            out.append(m)
        return out

    envs = {}
    for name in table:
        src = []
        for g in expand(inherited(table, name, "src"), set()):
            m = re.match(r"^\+<(.+)>$", g)
            if m:
                src.append(m.group(1))
        envs[name] = {
            "src": src,
            "tests": list(table[name].get("tests", [])),
            "flags": [f for f in inherited(table, name, "flags") if not f.startswith("${")],
        }
    return envs


def _match_glob(rel, glob):
    return fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(rel, glob.replace("*", "**"))


def load_graph():
    try:
        with open(DEP_GRAPH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _services_dir(path):
    m = re.match(r"^src/(services/[^/]+/)", path)
    return m.group(1) if m else None


def _src_hits(f, src_globs):
    rel = f[len("src/") :]
    hits = {name for name, g in src_globs if _match_glob(rel, g)}
    if hits:
        return hits
    sd = _services_dir(f)
    if sd:
        return {name for name, g in src_globs if g.startswith(sd)}
    return set()


def _classify_additive(f, base, head, known_envs):
    """Content-aware verdict for an ADDITIVE_SAFE file: a set of affected envs, or "FULL"."""
    # tools/ci_tooling/generate/example_footprints.py uses it too. Thus it stays a library, and this file does not copy
    # it.
    sys.path.insert(0, os.path.join(ROOT, "tools", "ci_tooling", "lib"))
    import affected_common as ac

    old = ac.file_at(base, f)
    new = ac.file_at(head, f)
    if f == "src/protocore_config.h":
        return set() if ac.config_header_additive(old, new) else "FULL"
    if f == "test/test_matrix.json":
        res = ac.matrix_changed_envs(old, new)
    else:  # platformio.ini
        res = ac.ini_changed_envs(old, new)
    if res == "FULL":
        return "FULL"
    return {e for e in res if e in known_envs}  # a new env is present in the HEAD ini we parsed


def classify(changed, envs, graph, total_testable, base=None, head=None):
    """Return "FULL", "NONE", or a sorted list of affected env names."""
    affected = set()
    src_globs = [(name, g) for name, e in envs.items() for g in e["src"]]
    known_envs = set(envs) - NEVER_SELECT
    test_map = {}
    for name, e in envs.items():
        for t in e["tests"]:
            test_map.setdefault(t, set()).add(name)

    for f in changed:
        f = f.strip().replace("\\", "/")
        if not f:
            continue
        # An additive gate / env change (with a diff base) selects only the new env(s), never FULL.
        if base is not None and f in ADDITIVE_SAFE:
            res = _classify_additive(f, base, head, known_envs)
            if res == "FULL":
                return "FULL"
            if res:
                affected |= res
            continue
        if f.endswith(".md"):
            continue  # markdown never affects compilation (even under a FORCE_FULL_ prefix)
        if f in FORCE_FULL_EXACT or f.startswith(FORCE_FULL_PREFIX):
            return "FULL"
        if f in IGNORE_EXACT or f.startswith(IGNORE_PREFIX):
            continue
        if f.startswith(("src/", "include/", "deps/")):
            # The compiler dep graph maps a source OR header to exactly the envs whose include closure has it. Thus a
            # feature header selects only the envs of its feature, and not FULL.
            if f in graph:
                affected |= set(graph[f]) - NEVER_SELECT
                continue
            # Absent from the graph (a brand-new file): attribute a source by its build_src_filter
            # glob and a new header by its services/<sub>/ dir.
            hits = _src_hits(f, src_globs) - NEVER_SELECT
            if hits:
                affected |= hits
                continue
            return "FULL"
        if f.startswith("test/"):
            m = re.match(r"^test/(test_[A-Za-z0-9_]+)(/|$)", f)
            if m:
                dirs = test_map.get(m.group(1))
                if not dirs:
                    return "FULL"  # a test dir with no env owning it
                affected |= dirs
                continue
            return "FULL"  # shared test infra under test/ not caught above
        # Anything else is a top-level path outside src/ + test/ + the build-config allowlist
        # handled above. It cannot affect what the native suite compiles.
        continue

    affected -= NEVER_SELECT
    if not affected:
        return "NONE"
    # A shared header hits almost every env; run FULL so coverage regenerates from scratch.
    if total_testable and len(affected) >= FULL_FRACTION * total_testable:
        return "FULL"
    return sorted(affected)


def cmd_env_select(a):
    if a.full:
        print("FULL")
        return 0
    changed = list(a.changed_file)
    if not sys.stdin.isatty():
        changed += sys.stdin.read().splitlines()
    changed = [c for c in changed if c.strip()]
    if not changed:
        print("NONE")
        return 0
    envs = matrix_envs(TABLE)
    result = classify(changed, envs, load_graph(), len(set(envs) - NEVER_SELECT), base=a.base, head=a.head)
    print(" ".join(result) if isinstance(result, list) else result)
    return 0


# ---------------------------------------------------------------------------
# env deps: the include closure every env compiles
# ---------------------------------------------------------------------------


def cmd_env_deps(a):
    """Map every src/ header and source to the envs whose translation units include it.

    Runs the compiler's own dependency scan (-MM) per env with that env's flags. Thus the answer is
    the include closure the env really compiles and not a guess from the src filter.
    """
    envs = matrix_envs(TABLE)
    names = a.envs or sorted(n for n in envs if envs[n]["tests"] and n not in NEVER_SELECT)
    graph = {}
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("no gcc on PATH", file=sys.stderr)
        return 1
    # One -MM per (env, TU). They share nothing and only the join writes graph. Thus the whole cross
    # product runs at once and the scan is bound by cores and not by the number of envs.
    jobs = []
    for name in names:
        e = envs.get(name)
        if not e:
            print("unknown env:", name, file=sys.stderr)
            return 1
        incs, defs = _flag_split(e["flags"])
        for tu in _resolve_src(e["src"]):
            jobs.append((name, [cc, "-MM", "-std=c11", "-D_POSIX_C_SOURCE=200809L"] + defs + incs + [tu]))

    def scan(job):
        name, cmd = job
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            return name, ()  # an env whose TU does not preprocess alone contributes nothing
        return name, tuple(d for d in _parse_mm(r.stdout) if d.startswith("src/"))

    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
        for name, deps in pool.map(scan, jobs):
            for dep in deps:
                graph.setdefault(dep, set()).add(name)
            done += 1
            if a.progress and (done % 100 == 0 or done == len(jobs)):
                print("  [%d/%d] scans" % (done, len(jobs)), file=sys.stderr)
    # A named subset re-scans only those envs. So it carries every other env's entries over from the
    # graph on disk: drop the rescanned names, then merge what this run found.
    if a.envs:
        rescanned = set(names)
        try:
            with open(DEP_GRAPH, encoding="utf-8") as fh:
                prior = json.load(fh)
        except (OSError, ValueError):
            prior = {}
        for dep, owners in prior.items():
            keep = [o for o in owners if o not in rescanned]
            if keep:
                graph.setdefault(dep, set()).update(keep)
    out = {k: sorted(v) for k, v in sorted(graph.items())}
    with open(DEP_GRAPH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    print("wrote %s: %d files across %d envs" % (DEP_GRAPH, len(out), len(names)))
    return 0


def _parse_mm(text):
    text = text.replace("\\\n", " ")
    parts = text.split(":", 1)
    if len(parts) != 2:
        return []
    out = []
    for tok in parts[1].split():
        p = os.path.relpath(os.path.abspath(os.path.join(ROOT, tok)), ROOT).replace("\\", "/")
        out.append(p)
    return out


def cmake_global_defines():
    """The defines that test/CMakeLists.txt gives every target, with each ${NAME} read from its CACHE default.

    ProtoCore, MMgr and idemIP must read one word and one index. A ProtoCore file gets the word of the board
    profile through platform.h, and an MMgr file reads only these defines. Without them an MMgr file takes
    the word of the host, and a struct that holds an embed_word then has two layouts in one program.
    """
    with open(os.path.join(ROOT, "test", "CMakeLists.txt"), encoding="utf-8") as f:
        text = f.read()
    values = dict(re.findall(r"^set\((\w+) (\S+) CACHE", text, re.M))
    out = []
    for block in re.findall(r"^add_compile_definitions\(([^)]*)\)", text, re.M):
        for token in block.split():
            out.append("-D" + re.sub(r"\$\{(\w+)\}", lambda name: values[name.group(1)], token))
    return out


CMAKE_GLOBAL_DEFINES = cmake_global_defines()


def _flag_split(flags):
    """Split the build_flags of an env into include args and define args, and drop ini interpolation."""
    incs, defs = [], []
    it = iter(flags)
    for f in it:
        if f.startswith("${") or f.startswith(";"):
            continue
        if f.startswith("-I"):
            incs.append(f if len(f) > 2 else "-I" + next(it, ""))
        elif f.startswith("-D"):
            defs.append(f)
    # The CMake build gives every target these. A define that the env sets itself keeps the env's value.
    named = {define[2:].split("=", 1)[0] for define in defs}
    defs.extend(define for define in CMAKE_GLOBAL_DEFINES if define[2:].split("=", 1)[0] not in named)
    # The set is the same as tools/ci_tooling/build/gen_cmake.py BASE_INCLUDES, and the include directories of pc_deps
    # in src/CMakeLists.txt.
    for base in (
        "-Itest/core_setup/hal/host",
        "-Itest/support",
        "-Isrc",
        "-I.",
    ) + DEP_INCLUDES:
        if base not in incs:
            incs.append(base)
    return incs, defs


# MMgr, embedded_types and idemIP, the submodules under deps/. src/CMakeLists.txt reads the same directory.
DEPS = "deps"
# cmake/ProtoCoreDeps.cmake lists the sources and the include directories of the submodules for every build.
DEPS_CMAKE = os.path.join(ROOT, "cmake", "ProtoCoreDeps.cmake")


def deps_list(name):
    """The quoted entries of the set(name ...) of cmake/ProtoCoreDeps.cmake, in their order."""
    with open(DEPS_CMAKE, encoding="utf-8") as f:
        block = re.search(r"^set\(" + name + r"\b(.*?)\)", f.read(), re.MULTILINE | re.DOTALL)
    return re.findall(r'"([^"]+)"', block.group(1))


DEP_INCLUDES = tuple("-I" + DEPS + "/" + path for path in deps_list("PROTOCORE_DEP_INCLUDE_DIRS"))


def mmgr_sources():
    """The sources of MMgr, from cmake/ProtoCoreDeps.cmake, which lists them for pc_mmgr. Every env links them."""
    return [DEPS + "/MMgr/src/" + s for s in deps_list("PROTOCORE_MMGR_SOURCES")]


# The host hooks of the turnstiles, which include/CMakeLists.txt builds as pc_mmgr_host_hooks. Every
# env links them beside MMgr. On Windows the hooks call into the synchronization library.
MMGR_HOST_HOOKS = DEPS + "/MMgr/test/support/host_wait.c"
MMGR_HOST_HOOKS_INCLUDE = "-I" + DEPS + "/MMgr/test/support"
MMGR_HOST_LIBS = ["-lm", "-lsynchronization"] if os.name == "nt" else ["-lm"]
# On a MinGW target, a reference to a weak name keeps the offset of the weak default in its section.
# One section for each function and object puts every weak default at offset 0, as the CMake build does.
WEAK_SECTION_FLAGS = ["-ffunction-sections", "-fdata-sections"] if os.name == "nt" else []


def idemip_sources():
    """The sources of idemIP, from cmake/ProtoCoreDeps.cmake, which lists them for pc_idemip.

    The direct compile reads the same list, and thus builds the same idemIP as the CMake build. The
    capabilities come from src/idemip_capabilities.h, on the include path of each build.
    """
    return [DEPS + "/idemIP/src/" + s for s in deps_list("PROTOCORE_IDEMIP_SOURCES")]


def arith_sources():
    """The source of arith, from cmake/ProtoCoreDeps.cmake, which lists it for pc_arith. Every env links it."""
    return [DEPS + "/arith/src/" + s for s in deps_list("PROTOCORE_ARITH_SOURCES")]


def _resolve_src(globs):
    """Expand an env's build_src_filter '+<glob>' entries into repo-relative .c paths.

    The step reads an entry under src/ first, and then from the repo root, because ports/ is a root directory.
    Thus the backends that an env names there ("src/ports/portable/portable_bignum.c") resolve only from the
    root. The step reports an entry that matches neither, and does not drop it.

    The result has each path one time, for any count of entries that reach it. An env that extends a stack base gets the
    filter of that base, and then names files of its own, and the two overlap. One .c compiled twice is every symbol in
    it defined twice, which the linker refuses.
    """
    import glob as _glob

    out = []
    seen = set()
    for g in globs:
        stem = g[3:] if g.startswith("../") else g
        stem = stem.replace("../", "")
        hits = []
        for rel in ("src/" + stem, stem):
            full = os.path.join(ROOT, rel)
            if os.path.isfile(full):
                hits = [rel.replace("\\", "/")]
                break
            found = [
                os.path.relpath(h, ROOT).replace("\\", "/")
                for h in _glob.glob(full, recursive=True)
                if h.endswith(".c")
            ]
            if found:
                hits = found
                break
        if not hits:
            print("  src filter matches nothing: %s" % g, file=sys.stderr)
            continue
        for h in hits:
            if h not in seen:
                seen.add(h)
                out.append(h)
    return out


# ---------------------------------------------------------------------------
# runners / keys: the logic the PlatformIO pre-build hooks call
# ---------------------------------------------------------------------------

GENERATED_RUNNER = "unity_runner.c"

RUBY_GLOBS = (
    r"C:\tools\ruby*\bin\ruby.exe",
    r"C:\Ruby*\bin\ruby.exe",
    r"C:\Program Files\Ruby*\bin\ruby.exe",
    "/usr/bin/ruby",
    "/usr/local/bin/ruby",
    "/opt/homebrew/bin/ruby",
)


def find_ruby():
    """Ruby runs the generator. If Ruby is not there, that is an error, and never a silent skip."""
    found = shutil.which("ruby")
    if found:
        return found
    import glob as _glob

    for pattern in RUBY_GLOBS:
        for hit in sorted(_glob.glob(pattern), reverse=True):  # newest install first
            if os.path.isfile(hit):
                return hit
    return None


def find_unity_generator(libdeps=None, envname=None):
    """Unity is a lib_dep. Thus the generator lives under an env's libdeps."""
    libdeps = libdeps or os.path.join(ROOT, ".pio", "libdeps")
    candidates = []
    if envname:
        candidates.append(os.path.join(libdeps, envname, "Unity", "auto", "generate_test_runner.rb"))
    if os.path.isdir(libdeps):
        for d in sorted(os.listdir(libdeps)):
            candidates.append(os.path.join(libdeps, d, "Unity", "auto", "generate_test_runner.rb"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


# What generate_test_runner.rb of Unity collects, and the shape that a case must have for it. A function that does not
# match is not an error to the generator. The generator does not register it, and the suite passes without that case.
# The reports below break that silence.
UNITY_CASE = re.compile(r"^[ \t]*void[ \t]+(test_\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)", re.M)
NEAR_MISS = re.compile(r"^[ \t]*void[ \t]+(\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)[ \t]*\r?\n[ \t]*\{", re.M)
NOT_A_CASE = ("setUp", "tearDown", "main", "suiteSetUp", "suiteTearDown")
RUNNER_CASE = re.compile(r"^\s*run_test\(\s*(\w+)\s*,", re.M)


def runner_cases(path):
    """The cases Unity's generator will register in @p path, and the ones it will walk past."""
    s = open(path, encoding="utf-8").read()
    found = UNITY_CASE.findall(s)
    missed = [n for n in NEAR_MISS.findall(s) if n not in found and n not in NOT_A_CASE]
    return found, missed


def suite_source(suite_dir):
    """The one .c in a suite that holds its cases, or None."""
    if not os.path.isdir(suite_dir):
        return None
    for f in sorted(os.listdir(suite_dir)):
        p = os.path.join(suite_dir, f)
        if f.endswith(".c") and f != GENERATED_RUNNER and runner_cases(p)[0]:
            return p
    return None


def generate_runner(suite_dir, libdeps=None, envname=None):
    """Emit suite_dir/unity_runner.c from the one source that holds the cases.

    This is the bridge to generate_test_runner.rb of Unity. It turns a suite source into a runnable test. Thus, to write
    a test, write the cases and then run this step.
    """
    if not os.path.isdir(suite_dir):
        return None
    candidates = [f for f in sorted(os.listdir(suite_dir)) if f.endswith(".c") and f != GENERATED_RUNNER]
    # A suite that writes its own main() registers its own cases. Thus a generated runner beside it is a second main()
    # in the same link. The build compiles every .c in the suite directory. Thus the file alone breaks the build, and
    # not a request of the caller.
    for f in candidates:
        with open(os.path.join(suite_dir, f), encoding="utf-8", errors="replace") as fh:
            if "int main(" in fh.read():
                stale = os.path.join(suite_dir, GENERATED_RUNNER)
                if os.path.isfile(stale):
                    os.remove(stale)
                    print("removed %s: %s defines its own main()" % (os.path.relpath(stale, ROOT), f))
                return None
    sources = [f for f in candidates if runner_cases(os.path.join(suite_dir, f))[0]]
    if not sources:
        # A .c with no collectable case is the common way a new suite silently does nothing.
        for f in candidates:
            _, missed = runner_cases(os.path.join(suite_dir, f))
            if missed:
                raise SystemExit(
                    "runners: %s holds no case Unity's generator will register.\n"
                    "  It collects file-scope `void test_<name>(void)` and nothing else, so these\n"
                    "  are walked past and never run: %s\n"
                    "  Rename each to test_<name> - a case the generator skips costs coverage in\n"
                    "  silence, because the suite still passes."
                    % (os.path.relpath(os.path.join(suite_dir, f), ROOT), ", ".join(missed))
                )
        return None
    # The generator takes one input file and writes one main(). Thus, for a suite with its cases in several sources, no
    # single source can register them all. The step refuses here. It does not generate from the first source and drop
    # the rest.
    if len(sources) > 1:
        raise SystemExit(
            "runners: %s holds test cases in %d sources (%s).\n"
            "  Unity's generator registers one source per runner, so the rest would never run.\n"
            "  Put the cases in one file, or give each file its own suite directory."
            % (os.path.relpath(suite_dir, ROOT), len(sources), ", ".join(sources))
        )
    ruby = find_ruby()
    generator = find_unity_generator(libdeps, envname)
    if not ruby:
        raise SystemExit(
            "runners: ruby not found on PATH or in %s - install it "
            "(choco install ruby, or winget install RubyInstallerTeam.Ruby.3.4)" % ", ".join(RUBY_GLOBS[:3])
        )
    if not generator:
        raise SystemExit("runners: Unity's generate_test_runner.rb not found under .pio/libdeps")
    src = os.path.join(suite_dir, sources[0])
    out = os.path.join(suite_dir, GENERATED_RUNNER)
    subprocess.run([ruby, generator, src, out], check=True)
    # The pattern of the generator does not read the parameter list. Thus the generator registers a file-scope helper
    # with the name test_* as a case, and calls it with no arguments. Each registration that is not a `void
    # test_<name>(void)` in the source is such a helper. The step refuses it here, and removes the runner. Thus the next
    # build cannot link it.
    registered = set(RUNNER_CASE.findall(open(out, encoding="utf-8").read()))
    over = sorted(registered - set(runner_cases(src)[0]))
    if over:
        os.remove(out)
        raise SystemExit(
            "runners: %s registers %s, which is not a case.\n"
            "  Unity's generator collects on the name alone, so a helper called test_<something>\n"
            "  is registered and then called with no arguments. A case takes (void) and nothing\n"
            "  else - rename the helper, or mark it static." % (os.path.relpath(src, ROOT), ", ".join(over))
        )
    return out


def refresh_stale_runners(dirs):
    """Generate the runner again for each suite in @p dirs whose runner does not register each case of its source.

    The CMake build compiles the unity_runner.c that is on disk. A case that the runner does not register does not run,
    and the suite still passes. This step makes the runner agree with the source. It does not write a runner that
    agrees already. Thus the build does not compile that runner again.
    """
    refreshed = []
    for sd in dirs:
        src = suite_source(sd)
        if not src:
            continue
        with open(src, encoding="utf-8", errors="replace") as fh:
            if "int main(" in fh.read():
                continue
        out = os.path.join(sd, GENERATED_RUNNER)
        registered = set()
        if os.path.isfile(out):
            with open(out, encoding="utf-8", errors="replace") as fh:
                registered = set(RUNNER_CASE.findall(fh.read()))
        if registered != set(runner_cases(src)[0]):
            generate_runner(sd)
            refreshed.append(os.path.relpath(sd, ROOT).replace("\\", "/"))
    return refreshed


def cmd_runners_gen(a):
    for d in a.suite:
        full = d if os.path.isabs(d) else os.path.join(ROOT, d)
        out = generate_runner(full)
        if not out:
            print(
                "no runner for %s\n"
                "  This is the bridge to Unity's generate_test_runner.rb, and it found nothing to\n"
                "  register. A suite is <dir>/test_<name>.c holding file-scope\n"
                "  `void test_<case>(void)` functions plus setUp/tearDown; the generator collects\n"
                "  those and writes %s beside them.\n"
                "  Write the cases first, then run this, then `harness.py run <env>`." % (d, GENERATED_RUNNER)
            )
            continue
        src = suite_source(full)
        cases, missed = runner_cases(src) if src else ([], [])
        print("generated %s (%d cases)" % (os.path.relpath(out, ROOT), len(cases)))
        if missed:
            print(
                "  NOT REGISTERED, and so never run: %s\n"
                "  Unity's generator collects file-scope `void test_<name>(void)` only. Rename each\n"
                "  to test_<name>, or the suite passes without them." % ", ".join(missed)
            )
    return 0


def ensure_keys(if_absent=True):
    args = [sys.executable, "-m", "tools.crypto.gen_ssh_test_keys"]
    if if_absent:
        args.append("--if-absent")
    subprocess.run(args, cwd=ROOT, check=True)


def cmd_keys_ensure(a):
    ensure_keys(if_absent=not a.force)
    print("ssh test host key in place")
    return 0


# ---------------------------------------------------------------------------
# report merge / stable
# ---------------------------------------------------------------------------

# The names were once code-spanned; the writer no longer does it. Thus a row matches either way.
ROW_RE = re.compile(r"^\|\s*`?(test_[^`|\s]+)`?\s*\|\s*`?(native[^`|\s]*)`?\s*\|")
SEC_RE = re.compile(r"^##\s+(test_\S+)\s+-\s+(native\S*)\s+-\s")
CNT_RE = re.compile(r"(\d+)\s+passed(?:,\s+(\d+)\s+failed)?")
DUR_RE = re.compile(r"(\d+):(\d+):(\d+(?:\.\d+)?)\s*\|?\s*$")

GENERATED_RE = re.compile(r"^\*\*Generated:\*\*.*$")
RESULT_SECS = re.compile(r"(\*\*Result:\*\*.*?)\s*-\s*\d+s\s*$")
SUMMARY_ROW = re.compile(r"^(\|.*\|.*\|.*\|.*\|)\s*[0-9:.]+\s*\|\s*$")


def report_parse(text):
    from collections import OrderedDict

    lines = text.splitlines()
    i_sum = next((i for i, ln in enumerate(lines) if ln.strip() == "## Summary"), None)
    i_first_sec = next((i for i, ln in enumerate(lines) if SEC_RE.match(ln)), len(lines))
    rows = OrderedDict()
    row_idx = [i for i in range(i_sum or 0, i_first_sec) if ROW_RE.match(lines[i])]
    for i in row_idx:
        m = ROW_RE.match(lines[i])
        rows[(m.group(1), m.group(2))] = lines[i]
    first_row = row_idx[0] if row_idx else i_first_sec
    last_row = row_idx[-1] + 1 if row_idx else i_first_sec
    head = lines[:i_sum] if i_sum is not None else lines[:i_first_sec]
    summary_intro = lines[i_sum:first_row] if i_sum is not None else []
    mid = lines[last_row:i_first_sec]
    sections = OrderedDict()
    cur = None
    buf = []
    for ln in lines[i_first_sec:]:
        m = SEC_RE.match(ln)
        if m:
            if cur is not None:
                sections[cur] = "\n".join(buf).rstrip("\n")
            cur = (m.group(1), m.group(2))
            buf = [ln]
        else:
            buf.append(ln)
    if cur is not None:
        sections[cur] = "\n".join(buf).rstrip("\n")
    return head, summary_intro, rows, mid, sections


def dur_secs(row):
    m = DUR_RE.search(row.rstrip())
    if not m:
        return 0.0
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))


def cmd_report_merge(a):
    import datetime

    committed = open(a.committed, encoding="utf-8").read()
    partial = open(a.partial, encoding="utf-8").read()
    head, intro, rows, mid, sections = report_parse(committed)
    _, _, p_rows, _, p_sections = report_parse(partial)
    # An environment that ran has each of its suites in the partial report. A suite that is not there left it.
    ran = {env for _, env in p_rows}
    for kept, new in ((rows, p_rows), (sections, p_sections)):
        for key in [key for key in kept if key[1] in ran and key not in new]:
            del kept[key]
    for key, row in p_rows.items():
        rows[key] = row
    for key, sec in p_sections.items():
        sections[key] = sec
    passed = failed = 0
    for sec in sections.values():
        m = CNT_RE.search(sec.splitlines()[0])
        if m:
            passed += int(m.group(1))
            failed += int(m.group(2)) if m.group(2) else 0
    total_secs = int(round(sum(dur_secs(r) for r in rows.values())))
    icon = "\u274c" if failed else "\u2705"
    result = f"{icon} {passed} passed"
    if failed:
        result += f", {failed} failed"
    result += f" - {total_secs}s"
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = []
    for ln in head:
        if ln.startswith("**Generated:**"):
            out.append(f"**Generated:** {now}")
        elif ln.startswith("**Result:**"):
            out.append(f"**Result:** {result}")
        else:
            out.append(ln)
    out += intro
    out += list(rows.values())
    out += mid
    for key in sections:
        out.append(sections[key])
        out.append("")
    open(a.out, "w", encoding="utf-8", newline="\n").write("\n".join(out).rstrip("\n") + "\n")
    print(f"merged {len(p_sections)} suite(s) into {a.out}: {len(sections)} suites, {passed} passed, {failed} failed")
    return 0


def cmd_report_stable(a):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    with open(a.path, encoding="utf-8") as fh:
        text = fh.read()
    out = []
    for ln in text.splitlines():
        if GENERATED_RE.match(ln):
            ln = "**Generated:**"
        else:
            ln = RESULT_SECS.sub(r"\1", ln)
            m = SUMMARY_ROW.match(ln)
            if m:
                ln = m.group(1) + " |"
        out.append(ln)
    sys.stdout.write("\n".join(out) + "\n")
    return 0


# ---------------------------------------------------------------------------
# readme: the generated sections of test/README.md
# ---------------------------------------------------------------------------

README = findroot.at("test", "README.md")
ENV_BEGIN = "<!-- BEGIN GENERATED test-environments (edit test/test_matrix.json, run test/harness.py readme gen) -->"
ENV_END = "<!-- END GENERATED test-environments -->"
DIR_BEGIN = "<!-- BEGIN GENERATED test-directory (run test/harness.py readme gen) -->"
DIR_END = "<!-- END GENERATED test-directory -->"


def _cell(text):
    return re.sub(r"\s+", " ", (text or "").replace("|", "\\|")).strip()


def _first_sentence(desc):
    desc = _cell(desc)
    m = re.match(r"(.+?[.!?])(\s|$)", desc)
    out = m.group(1) if m else desc
    return (out[:200] + "...") if len(out) > 203 else out


ENV_TABLE_ROWS = 100  # the rows of one table of environments in test/README.md


def build_env_table():
    matrix = json.load(open(TABLE, encoding="utf-8"))
    envs = matrix.get("envs", matrix)
    rows = []
    for name in sorted(envs):
        e = envs[name]
        flags = e.get("flags", [])
        flag_txt = ", ".join(f"`{f.lstrip('-D')}`" for f in flags) if flags else "default"
        tests = ", ".join(f"`{t}`" for t in e.get("tests", [])) or "-"
        rows.append(f"| `{name}` | {flag_txt} | {tests} | {_first_sentence(e.get('desc', ''))} |")
    out = [
        f"The native test matrix has **{len(envs)} environments**, one for each feature. "
        "[`harness.py`](harness.py) makes them from [`test_matrix.json`](test_matrix.json) into "
        "[`platformio.ini`](../platformio.ini). Each builds a strict part of `src/` for its feature, with "
        "its own flags, and runs the test suite of that feature alone. Thus each feature always builds and "
        "passes its tests alone.\n",
    ]
    # The doc tokenizer of doxygen stops with a push-back overflow on one table of all the environments. Thus the
    # environments go in tables of ENV_TABLE_ROWS rows, and each table has its own header.
    for first in range(0, len(rows), ENV_TABLE_ROWS):
        if first:
            out.append("")
        out.append("| Environment | Feature flag(s) | Test suite(s) | Purpose |")
        out.append("| :--- | :--- | :--- | :--- |")
        out.extend(rows[first : first + ENV_TABLE_ROWS])
    return "\n".join(out)


def extract_assertions(lines):
    out = []
    for line in lines:
        line = line.strip()
        if "TEST_ASSERT" in line:
            m = re.search(r"TEST_ASSERT_([A-Z_]+)\((.*)\)", line)
            out.append(f"Assert {m.group(1).replace('_', ' ').lower()} ({m.group(2)})" if m else line)
    return out


def parse_test_file(filepath):
    content = open(filepath, encoding="utf-8", errors="ignore").read()
    run_tests = re.findall(r"RUN_TEST\(([a-zA-Z0-9_]+)\)", content)
    if not run_tests:
        run_tests = [
            t
            for t in re.findall(r"void\s+([a-zA-Z0-9_]+)\s*\(", content)
            if t.startswith(("test_", "stress_", "race_"))
        ]
    seen = set()
    run_tests = [x for x in run_tests if not (x in seen or seen.add(x))]
    lines = content.splitlines()
    cases = []
    for fn in run_tests:
        idx0 = next((i for i, ln in enumerate(lines) if re.match(r"^\s*void\s+" + re.escape(fn) + r"\s*\(", ln)), -1)
        if idx0 == -1:
            continue
        braces = 0
        started = False
        body = []
        for ln in lines[idx0:]:
            body.append(ln)
            if "{" in ln:
                braces += ln.count("{")
                started = True
            if "}" in ln and started:
                braces -= ln.count("}")
                if braces <= 0:
                    break
        # The first sentence of the first // comment in the body. The comment can wrap onto more // lines, and
        # thus the lines join before the cut of the sentence.
        comment = ""
        for k, ln in enumerate(body):
            t = ln.strip()
            if not t.startswith("//"):
                continue
            run = []
            for more in body[k:]:
                m = more.strip()
                if not m.startswith("//"):
                    break
                run.append(re.sub(r"^//\s*", "", m))
            joined = " ".join(run)
            if not any(x in joined.lower() for x in ("copyright", "spdx", "license")):
                comment = _first_sentence(joined)
                break
        # The description is the first comment of the body, or empty. The name of a test is not prose, and the directory
        # does not turn it into prose.
        cases.append({"fn_name": fn, "description": comment, "assertions": extract_assertions(body)})
    return cases


def build_test_directory():
    import glob as _glob

    # Suites live at any depth under test/ and are C, not C++: test/unit/<area>/test_x/test_x.c.
    suites = {}
    for fp in sorted(_glob.glob(os.path.join(ROOT, "test", "**", "test_*.c"), recursive=True)):
        if os.path.basename(fp) == GENERATED_RUNNER:
            continue
        cases = parse_test_file(fp)
        if cases:
            suites[os.path.basename(os.path.dirname(fp))] = cases
    total = sum(len(v) for v in suites.values())
    md = [
        f"A full directory of all **{total} test cases**, in **{len(suites)}** test suite directories. Open a "
        "suite to see its test cases, and open a test case to see its objective and assertions.\n"
    ]
    for suite, tests in sorted(suites.items()):
        md.append("<details>")
        md.append(f"<summary><b>{suite} ({len(tests)} tests)</b></summary>\n")
        for t in tests:
            md.append('  <details style="margin-left: 20px;">')
            if t["description"]:
                md.append(f"    <summary><b>{t['fn_name']}</b> &mdash; <i>{_cell(t['description'])}</i></summary>\n")
                md.append(f"    * **Objective**: {_cell(t['description'])}")
            else:
                md.append(f"    <summary><b>{t['fn_name']}</b></summary>\n")
            if t["assertions"]:
                md.append("    * **Assertions**:")
                for a in t["assertions"]:
                    # A Markdown code span, with a fence longer than each run of back quotes inside it.
                    fence = "`" * (max((len(r) for r in re.findall(r"`+", a)), default=0) + 1)
                    pad = " " if a.startswith("`") or a.endswith("`") else ""
                    md.append(f"      * {fence}{pad}{a}{pad}{fence}")
            md.append("  </details>\n")
        md.append("</details>\n")
    return "\n".join(md)


def marker_splice(text, begin, end, body, label):
    i = text.find(begin)
    j = text.find(end)
    if i == -1 or j == -1 or j < i:
        sys.exit(f"error: markers for '{label}' not found in test/README.md")
    return text[: i + len(begin)] + "\n\n" + body.rstrip() + "\n\n" + text[j:]


def cmd_readme_gen(a):
    text = open(README, encoding="utf-8").read()
    new = marker_splice(text, ENV_BEGIN, ENV_END, build_env_table(), "test-environments")
    new = marker_splice(new, DIR_BEGIN, DIR_END, build_test_directory(), "test-directory")
    if a.check:
        if new != text:
            sys.exit("test/README.md is out of date; run: harness.py readme gen")
        print("test/README.md is up to date.")
        return 0
    open(README, "w", encoding="utf-8", newline="\n").write(new)
    print("regenerated test/README.md generated sections (test-environments, test-directory).")
    return 0


# ---------------------------------------------------------------------------
# run: build and run an env natively, without pio
# ---------------------------------------------------------------------------


# The third-party libraries of the host build. One install under .pio/libdeps/host serves each env.
HOST_LIBS = ("throwtheswitch/Unity",)
HOST_LIBDEPS = os.path.join(ROOT, ".pio", "libdeps", "host")


def cmd_libs(a):
    """Install HOST_LIBS into .pio/libdeps/host, where the CMake build and the direct compile look."""
    os.makedirs(HOST_LIBDEPS, exist_ok=True)
    cmd = ["pio", "pkg", "install", "--storage-dir", HOST_LIBDEPS]
    for lib in HOST_LIBS:
        cmd += ["-l", lib]
    return subprocess.run(cmd, cwd=ROOT).returncode


def unity_src():
    """Unity's own sources, from any env's libdeps."""
    base = os.path.join(ROOT, ".pio", "libdeps")
    if not os.path.isdir(base):
        return None
    for d in sorted(os.listdir(base)):
        c = os.path.join(base, d, "Unity", "src")
        if os.path.isfile(os.path.join(c, "unity.c")):
            return c
    return None


def suite_dirs(env_entry):
    return [os.path.join(ROOT, "test", *t.split("/")) for t in env_entry["tests"]]


def inherited(envs, name, key, seen=None):
    """An env's @p key with its base chain in front of it.

    A stack base carries the flags and the sources for the envs that extend it and owns no suite of its own. Thus an env
    that names `base: env:native_stack_l46` and no src of its own gets everything from there. `gen` walks that chain to
    write `extends =`. A direct compile must walk it too. If not, it builds the suite against nothing, and the link
    cannot find the namespaces of the suite. The base goes first so the env's own entries are the later word.
    """
    seen = seen or set()
    if name in seen or name not in envs:
        return []
    seen.add(name)
    e = envs[name]
    base = e.get("base", "")
    out = []
    if base.startswith("env:"):
        out = inherited(envs, base[len("env:") :], key, seen)
    return out + list(e.get(key, []))


COV_BUILD = ".pio_cov"  # per-env .gcno/.gcda from the instrumented build
# Objects an env compiles uninstrumented, because gcov aborts reading their counters from that env
# (`*** buffer overflow detected ***`) though the suite passes, under AddressSanitizer and UBSan
# too. The other envs that build the file still measure it. Thus the merge still covers it.
COV_SKIP = {}
COV_REPORTS = "coverage_reports"  # per-env gcovr tracefiles, unioned once every env has run


def gcovr_cmd():
    """A runnable gcovr: the interpreter that can `-m gcovr`, else the console script.

    The interpreter running this harness is often PlatformIO's venv, which has no gcovr. Thus
    sys.executable alone silently produces no report.
    """
    for cand in (sys.executable, shutil.which("python3"), shutil.which("python")):
        if not cand:
            continue
        p = subprocess.run([cand, "-m", "gcovr", "--version"], capture_output=True, text=True)
        if p.returncode == 0:
            return [cand, "-m", "gcovr"]
    exe = shutil.which("gcovr")
    if exe:
        return [exe]
    return None


def _obj_for(objdir, src):
    """One object per source, named after its whole path: basenames repeat across src/."""
    return os.path.join(objdir, src.replace("/", "_").replace("\\", "_")[:-2] + ".o")


_OWED = None


def owed_includes(srcs):
    """`-include` args for what a yanked header no longer carries (test/yanked_includes.json).

    tools/dev_env/yank_includes.py takes an include out of a header, and records what each source file now owes. CMake
    forces the include onto exactly that file, and this path compiles an env in one command. Thus this path forces the
    union over the sources of the env. An include guard makes the wider reach a no-op. The list has no file that already
    has the include.
    """
    global _OWED
    if _OWED is None:
        p = os.path.join(ROOT, "test", "yanked_includes.json")
        try:
            with open(p, encoding="utf-8") as f:
                _OWED = json.load(f).get("owed", {})
        except (OSError, ValueError):
            _OWED = {}
    if not _OWED:
        return []
    want = []
    for s in srcs:
        for w in _OWED.get(s.replace("\\", "/"), []):
            h = w.strip('"<>')
            if h not in want:
                want.append(h)
    out = []
    for h in want:
        out += ["-include", h]
    return out


def _compile_each(cmds, jobs):
    """Run each compile of @p cmds, at most @p jobs at a time. The first failure as (src, stderr), or None.

    The objects of one env are independent of each other. Thus they compile in any order, and the link waits for all.
    """
    if not cmds:
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        done = list(pool.map(lambda sc: (sc[0], subprocess.run(sc[1], capture_output=True, text=True, cwd=ROOT)), cmds))
    for src, p in done:
        if p.returncode != 0:
            return src, p.stderr.strip()
    return None


def condition_flags(cc):
    """The flag for the condition coverage of @p cc: GCC has it from version 14. No flag for an older one."""
    p = subprocess.run([cc, "-dumpversion"], capture_output=True, text=True)
    major = p.stdout.strip().split(".")[0]
    return ["-fcondition-coverage"] if major.isdigit() and int(major) >= 14 else []


def host_compiler():
    """The C compiler of the direct build, or None.

    The ccache masquerade dir comes first. It keys on the preprocessed source and the flags. Thus the library and Unity
    compiles that envs repeat hit the cache, and the compiler does not run again.
    """
    for c in ("/usr/lib/ccache/gcc", "/usr/lib/ccache/cc"):
        if os.path.isfile(c):
            return c
    return shutil.which("gcc") or shutil.which("cc")


def build_and_run(name, e, jobs, keep, verbose, debug=False, coverage=False, runners=None):
    """Compile an env's sources + its suite into one binary and run it. Returns (rc, output).

    Under coverage, each translation unit compiles to its own object under .pio_cov/<env>/. Thus gcovr can find the
    .gcno files, and the .gcda files of the run go beside them. The objects compile @p jobs at a time. The plain path
    stays one compile-and-link command.

    @p runners maps a suite directory to its generated runner, or to None where the suite has its own main(). Where the
    caller gives it, this call does not write a runner. Thus envs that share a suite can build at the same time.
    """
    cc = host_compiler()
    if not cc:
        return 1, "no gcc on PATH"
    usrc = unity_src()
    if not usrc:
        return 1, "Unity sources not found under .pio/libdeps - run `python test/harness.py libs` once"
    incs, defs = _flag_split(e["flags"])
    incs.append("-I" + os.path.relpath(usrc, ROOT).replace("\\", "/"))
    tus = _resolve_src(e["src"])
    tus += [source for source in mmgr_sources() if source not in tus]
    tus += [source for source in idemip_sources() if source not in tus]
    tus += [source for source in arith_sources() if source not in tus]
    tus.append(MMGR_HOST_HOOKS)
    incs.append(MMGR_HOST_HOOKS_INCLUDE)
    tus.append(os.path.relpath(os.path.join(usrc, "unity.c"), ROOT).replace("\\", "/"))
    out_lines = []
    rc_total = 0
    for sd in suite_dirs(e):
        if not os.path.isdir(sd):
            out_lines.append("missing suite dir: " + os.path.relpath(sd, ROOT))
            rc_total = 1
            continue
        cases = [f for f in sorted(os.listdir(sd)) if f.endswith(".c") and f != GENERATED_RUNNER]
        srcs = list(tus) + [os.path.relpath(os.path.join(sd, f), ROOT).replace("\\", "/") for f in cases]
        # The generator of Unity registers a suite with no main() of its own, as the PlatformIO hook does.
        if runners is not None:
            gen = runners.get(sd)
        else:
            has_main = any("int main(" in open(os.path.join(sd, f), encoding="utf-8").read() for f in cases)
            gen = None if has_main else generate_runner(sd)
        if gen:
            srcs.append(os.path.relpath(gen, ROOT).replace("\\", "/"))
        exe = os.path.join(ROOT, ".pio", "native", name + ".exe")
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        opt = ["-g", "-O0"] if debug else ["-O1"]
        # The coverage counters are the measurement. Thus the optimizer stays out of the way. The worker tests run
        # threads, and a plain counter update from two threads loses counts. gcovr then reads negative hits and ignores
        # the lines. An atomic update keeps every count. The .gcno files keep the absolute path of each source. Thus gcov
        # finds the sources from the object directory of the env, where cov_one runs it.
        #
        # -MMD writes a depfile beside each object. The kept measurement of an env names each file that the depfiles
        # list, and env_inputs reads them.
        #
        # EMBED_INLINE puts a copy of a header function at each call, and each copy has its own branches. Their number
        # then depends on the callers, and not on the code. The definition here gives each file one copy.
        if coverage:
            opt = ["-g", "-O0", "--coverage", "-fprofile-update=atomic", "-fprofile-abs-path", "-MMD"]
            opt += ["-DEMBED_INLINE=static inline"] + condition_flags(cc)
        # -O0 writes the unused static dispatch table of each header. A table names the entries of its module, whether
        # the env gates that module in or not. Section GC drops the unreferenced tables at link, the way -O1 drops them
        # at compile. Thus their relocations are never resolved.
        gc = []
        if "-O0" in opt:
            opt = opt + ["-ffunction-sections", "-fdata-sections"]
            gc = ["-Wl,--gc-sections"]
        base = (
            [cc, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-fno-exceptions", "-Werror=implicit-function-declaration"]
            + WEAK_SECTION_FLAGS
            + opt
            + defs
            + incs
            + ["-I" + os.path.relpath(sd, ROOT).replace("\\", "/")]
            + owed_includes(srcs)
        )
        if coverage:
            objdir = os.path.join(ROOT, COV_BUILD, name)
            os.makedirs(objdir, exist_ok=True)
            objs = []
            compiles = []
            for src in srcs:
                obj = _obj_for(objdir, src)
                skipped = src in COV_SKIP.get(name, ())
                c = [flag for flag in base if not (skipped and flag == "--coverage")] + ["-c", src, "-o", obj]
                if verbose:
                    out_lines.append(" ".join(c))
                compiles.append((src, c))
                objs.append(obj)
            failed = _compile_each(compiles, jobs)
            if failed:
                out_lines.append("BUILD FAILED %s (%s)\n%s" % (name, failed[0], failed[1]))
                rc_total = 1
                continue
            cmd = [cc, "--coverage"] + gc + objs + ["-o", exe] + MMGR_HOST_LIBS
        else:
            cmd = base + gc + srcs + ["-o", exe] + MMGR_HOST_LIBS
        if verbose:
            out_lines.append(" ".join(cmd))
        b = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if b.returncode != 0:
            out_lines.append("BUILD FAILED %s\n%s" % (name, b.stderr.strip()))
            rc_total = 1
            continue
        r = subprocess.run([exe], capture_output=True, text=True, cwd=ROOT)
        out_lines.append(r.stdout.strip())
        if r.returncode != 0:
            # A suite that stops in the middle of its run prints no Unity line, and says nothing on stdout. Thus,
            # without the exit status and stderr, the env fails with an empty record. Then you must run the suites
            # again, one at a time, to find it.
            note = "RUN FAILED %s (%s) exit=%d" % (name, os.path.relpath(sd, ROOT).replace("\\", "/"), r.returncode)
            if r.stderr.strip():
                note += "\n" + r.stderr.strip()
            out_lines.append(note)
            rc_total = 1
        if not keep:
            try:
                os.unlink(exe)
            except OSError:
                pass
    return rc_total, "\n".join(out_lines)


# A Windows path starts with a drive and its colon, as in D:\repo\test\x.c. The pattern takes that one colon.
UNITY_LINE = re.compile(
    r"^(?P<file>(?:[A-Za-z]:)?[^:]*[/\\][^:]+\.c):(?P<line>\d+):(?P<test>[A-Za-z_]\w*):(?P<st>PASS|FAIL|IGNORE)"
)


def parse_unity(text):
    """Per-test results out of a suite's Unity output: [(suite, test, status)]."""
    out = []
    for ln in text.splitlines():
        m = UNITY_LINE.match(ln.strip())
        if not m:
            continue
        suite = os.path.basename(os.path.dirname(m.group("file").replace("\\", "/")))
        out.append((suite, m.group("test"), m.group("st")))
    return out


def describe_suite(suite):
    """fn_name -> humanized description for one suite, from its own source."""
    import glob as _glob

    for fp in _glob.glob(os.path.join(ROOT, "test", "**", suite, "*.c"), recursive=True):
        if os.path.basename(fp) == GENERATED_RUNNER:
            continue
        cases = parse_test_file(fp)
        if cases:
            return {c["fn_name"]: c["description"] for c in cases}
    return {}


def write_report(path, results, envs_run, passed, failed, secs, unbuilt=()):
    """The run's TEST_REPORT.md: a header, then one collapsible section per suite.

    An env in @p unbuilt ran no test. Thus it has no Unity line to count and no suite section. The
    header states it, because a total read from Unity lines alone reads green over a matrix that
    did not compile.
    """
    mark = "✅" if not (failed or unbuilt) else "❌"
    not_built = ", %d envs did not build" % len(unbuilt) if unbuilt else ""
    md = [
        "# Test Report",
        "",
        "**Generated:** " + time.strftime("%Y-%m-%d %H:%M:%S"),
        "**Command:** `harness.py run` over %d native envs" % envs_run,
        "**Result:** %s %d passed, %d failed%s - %ds" % (mark, passed, failed, not_built, secs),
        "",
        "---",
        "",
    ]
    if unbuilt:
        md += ["## Envs that did not build", ""] + ["- `%s`" % name for name in unbuilt] + ["", "---", ""]
    md += [
        "## Summary",
        "",
        "| Suite | Environment | Tests | Status | Duration |",
        "| :---- | :---------- | ----: | :----: | -------: |",
    ]
    for env, suite, cases in results:
        nf = sum(1 for _, s in cases if s == "FAIL")
        md.append("| %s | %s | %d | %s | - |" % (suite, env, len(cases), "✅" if not nf else "❌"))
    md.append("")
    for env, suite, cases in results:
        nf = sum(1 for _, s in cases if s == "FAIL")
        head = "✅ %d passed" % len(cases) if not nf else "❌ %d of %d failed" % (nf, len(cases))
        desc = describe_suite(suite)
        md += [
            "---",
            "",
            "## %s - %s - %s" % (suite, env, head),
            "",
            "<details>",
            "<summary><b>Expand Suite Details</b></summary>",
            "",
            "|   # | Test | Status | Description |",
            "| --: | :--- | :----: | :---------- |",
        ]
        for i, (test, st) in enumerate(cases, 1):
            icon = {"PASS": "✅", "FAIL": "❌", "IGNORE": "⚠️"}[st]
            md.append("| %3d | `%s` | %s | %s |" % (i, test, icon, _cell(desc.get(test, ""))))
        md += ["", "</details>", ""]
    full = os.path.join(ROOT, *path.split("/")) if not os.path.isabs(path) else path
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")


def cov_one(gc, name):
    """gcovr one env's instrumented build into a tracefile. True when it produced one.

    JSON, and not the SonarQube format, because that format keeps only a per-line (branchesToCover, coveredBranches)
    aggregate. Thus the step cannot union two envs that cover different branches of one condition. The JSON of gcovr
    keeps the per-branch counts that --add-tracefile needs.

    gcov writes a .gcov file for each source into its working directory, with a name that the path of the source sets.
    Envs that measure in parallel thus write the same names. Thus each env runs gcov in its own object directory.
    """
    os.makedirs(os.path.join(ROOT, COV_REPORTS), exist_ok=True)
    js = "%s/%s.json" % (COV_REPORTS, name)
    objdir = "%s/%s" % (COV_BUILD, name)
    p = subprocess.run(
        gc
        + [
            "--root",
            ".",
            "--filter",
            "src/.*",
            "--gcov-ignore-parse-errors",
            "--gcov-object-directory",
            objdir,
            "--json",
            js,
            objdir,
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    full = os.path.join(ROOT, js)
    produced = p.returncode == 0 and os.path.isfile(full) and os.path.getsize(full) > 0
    if not produced:
        # The caller names the env and refuses the merge. What gcovr said is the only record of why.
        # A hit-count warning repeats for each line of a file. A run of them can hide the error. Thus the record
        # keeps their count and the other lines.
        lines = p.stderr.strip().split("\n")
        hits = [line for line in lines if "hits in" in line]
        rest = "\n".join(line for line in lines if "hits in" not in line)
        print(
            "  gcovr exit %d for %s (%d hit-count warnings left out):\n%s"
            % (p.returncode, name, len(hits), rest[-12000:]),
            file=sys.stderr,
        )
        return False
    stable_branches(full)
    return True


def stable_branches(tracefile):
    """Give each branch of a tracefile the identity that it has in each env. See branch_ids.py."""
    sys.path.insert(0, ROOT)
    from tools.ci_tooling.coverage import branch_ids

    branch_ids.stable(tracefile)


COV_MERGED = "build/coverage_merged.json"  # the union with its conditions, which the SonarQube format does not have


def cov_merge(gc, out_rel):
    """Union every per-env tracefile into one SonarQube report, then fold duplicate lines.

    merge-mode-functions=separate, and not the default strict. A build knob can put two definitions of one function in
    one file. Envs that compile different arms then report it at different lines, and strict calls that a conflict. The
    separate mode keeps one entry for each definition. It also writes the inline lines of a header one time for each TU
    that includes it. The generic format requires each line one time for each file, and thus the dedupe pass folds
    those.
    """
    out = os.path.join(ROOT, *out_rel.split("/"))
    p = subprocess.run(
        gc
        + ["--add-tracefile", "%s/*.json" % COV_REPORTS, "--merge-mode-functions=separate", "--sonarqube", out]
        + ["--json", os.path.join(ROOT, *COV_MERGED.split("/"))],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if p.returncode != 0 or not os.path.isfile(out):
        print((p.stdout or "")[-2000:] + (p.stderr or "")[-2000:], file=sys.stderr)
        return False
    sys.path.insert(0, ROOT)
    from tools.ci_tooling.coverage import dedupe_sonar_cov

    dedupe_sonar_cov.dedupe(out)
    from tools.ci_tooling.coverage import conditions

    conditions.write(os.path.join(ROOT, *COV_MERGED.split("/")), os.path.join(os.path.dirname(out), "conditions.tsv"))
    return True


# The files that set each build and each run of the harness. A change to one of them makes each kept measurement stale.
COV_KEEP_FILES = ("test/harness.py", "test/yanked_includes.json", "tools/ci_tooling/coverage/branch_ids.py")

# The target of a depfile, up to the colon after the object. An absolute target on Windows has a colon of its own.
DEP_TARGET = re.compile(r"^.*?\.o:\s", re.S)


def file_digest(path, memo):
    """The SHA-256 of a file under ROOT as hex, or a fixed mark when the file is not there. @p memo keeps each digest."""
    if path not in memo:
        try:
            with open(os.path.join(ROOT, path), "rb") as fh:
                memo[path] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            memo[path] = "missing"
    return memo[path]


def toolchain_id(gc):
    """The versions of the compiler and of gcovr, and the digest of each file of COV_KEEP_FILES, as one text."""
    lines = []
    for cmd in ([host_compiler() or "gcc", "--version"], gc + ["--version"]):
        p = subprocess.run(cmd, capture_output=True, text=True)
        lines.append((p.stdout.strip().splitlines() or [""])[0])
    memo = {}
    lines += ["%s %s" % (path, file_digest(path, memo)) for path in COV_KEEP_FILES]
    return "\n".join(lines)


def env_stamp(toolchain, entry, inputs, memo):
    """One digest over the toolchain, the matrix entry of an env, and the content of each input of the env."""
    h = hashlib.sha256(toolchain.encode())
    h.update(json.dumps(entry, sort_keys=True).encode())
    for path in sorted(inputs):
        h.update(("\n%s %s" % (path, file_digest(path, memo))).encode())
    return h.hexdigest()


def env_inputs(name, e):
    """Each file under ROOT that the last coverage build of an env read, as a path from ROOT.

    The list is the union of the depfiles of the objects of the env, and of each file in its suite directories. The
    suite directories hold the data files that a suite reads when it runs. The generated runner is not in the list.
    The suite files and the harness give its content.
    """
    found = set()
    objdir = os.path.join(ROOT, COV_BUILD, name)
    for entry in sorted(os.listdir(objdir)) if os.path.isdir(objdir) else []:
        if not entry.endswith(".d"):
            continue
        with open(os.path.join(objdir, entry), encoding="utf-8", errors="replace") as fh:
            listed = DEP_TARGET.sub("", fh.read().replace("\\\n", " "), count=1).split()
        found.update(listed)
    for sd in suite_dirs(e):
        if os.path.isdir(sd):
            found.update(os.path.join(sd, f) for f in os.listdir(sd) if os.path.isfile(os.path.join(sd, f)))
    inputs = set()
    for path in found:
        rel = os.path.relpath(os.path.join(ROOT, path), ROOT).replace("\\", "/")
        if not rel.startswith("../") and os.path.basename(rel) != GENERATED_RUNNER:
            inputs.add(rel)
    return sorted(inputs)


def kept_run(keep_dir, name, e, toolchain, memo):
    """The Unity output of the kept measurement of an env, when its stamp still holds. Else None.

    The stamp holds when the toolchain, the matrix entry, and each input that the kept build read are the same. Then a
    new build compiles the same text with the same compiler, and the kept tracefile is that measurement.
    """
    base = os.path.join(keep_dir, name)
    try:
        with open(base + ".stamp", encoding="utf-8") as fh:
            stamp = json.load(fh)
        with open(base + ".out", encoding="utf-8") as fh:
            out = fh.read()
    except (OSError, ValueError):
        return None
    if not os.path.isfile(base + ".json") or env_stamp(toolchain, e, stamp["inputs"], memo) != stamp["stamp"]:
        return None
    return out


def keep_run(keep_dir, name, e, out, toolchain, memo):
    """Keep the tracefile, the Unity output and the stamp of the env that has just passed, for the next run."""
    os.makedirs(keep_dir, exist_ok=True)
    base = os.path.join(keep_dir, name)
    inputs = env_inputs(name, e)
    shutil.copyfile(os.path.join(ROOT, COV_REPORTS, name + ".json"), base + ".json")
    with open(base + ".out", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out)
    with open(base + ".stamp", "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"stamp": env_stamp(toolchain, e, inputs, memo), "inputs": inputs}, fh)


def prune_kept(keep_dir, names):
    """Remove each kept measurement of an env that is not in @p names."""
    for entry in os.listdir(keep_dir) if os.path.isdir(keep_dir) else []:
        stem, ext = os.path.splitext(entry)
        if ext in (".json", ".out", ".stamp") and stem not in names:
            os.unlink(os.path.join(keep_dir, entry))


HOST_COV = "build/host_cov"  # the instrumented host examples and their tracefiles


def cmd_host_coverage(a):
    """Build each named host example for gcov, run its checks, and write its tracefile to build/host_cov/<name>.json.

    The checks of examples/host/check_host_example.py run the real peers, such as the OpenSSH client, against the
    example. They need the TAP device of examples/host/README.md. The exit is 3 when an example gives no tracefile,
    1 when a check fails, and 0 when each check passes. A tracefile from a run with a failed check is still written.
    """
    gc = gcovr_cmd()
    if not gc:
        print("error: no gcovr (tried `-m gcovr` on this interpreter, python3, python, and PATH)")
        return 3
    rc = 0
    for name in a.example:
        build = "%s/%s" % (HOST_COV, name)
        shutil.rmtree(os.path.join(ROOT, build), ignore_errors=True)
        steps = (
            ["cmake", "-S", "examples/host/" + name, "-B", build, "-G", "Ninja", "-DPROTOCORE_HOST_COVERAGE=ON"],
            ["cmake", "--build", build, "-j", str(a.jobs)],
        )
        for step in steps:
            if subprocess.run(step, cwd=ROOT).returncode != 0:
                print("error: %s did not build" % name, file=sys.stderr)
                return 3
        program = os.path.join(ROOT, build, name)
        check = subprocess.run([sys.executable, "examples/host/check_host_example.py", name, program], cwd=ROOT)
        if check.returncode != 0:
            rc = 1
        js = "%s/%s.json" % (HOST_COV, name)
        p = subprocess.run(
            gc + ["--root", ".", "--filter", "src/.*", "--gcov-ignore-parse-errors", "--json", js, build],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        full = os.path.join(ROOT, js)
        if p.returncode != 0 or not os.path.isfile(full) or os.path.getsize(full) == 0:
            print("  gcovr exit %d for %s:\n%s" % (p.returncode, name, p.stderr[-12000:]), file=sys.stderr)
            return 3
        print("Coverage of %s written: %s" % (name, js))
    return rc


def find_pio():
    """PlatformIO Core, from PATH or the places its installers put it."""
    p = shutil.which("pio") or shutil.which("platformio")
    if p:
        return p
    home = os.path.expanduser("~")
    for c in (
        os.path.join(home, ".platformio", "penv", "Scripts", "pio.exe"),
        os.path.join(home, ".platformio", "penv", "bin", "pio"),
        os.path.join(home, ".pio-venv", "bin", "pio"),
        os.path.join(home, ".local", "bin", "pio"),
    ):
        if os.path.isfile(c):
            return c
    return None


def run_pio(a):
    """Run envs through `pio test`, one env per invocation."""
    pio = find_pio()
    if not pio:
        print("error: PlatformIO Core not found - install it or put pio on PATH")
        return 1
    with open(TABLE, encoding="utf-8") as f:
        table = json.load(f)["envs"]
    names = a.envs or [n for n, e in table.items() if e.get("tests") and n not in NEVER_SELECT]
    failed = []
    total = len(names)
    for i, name in enumerate(names, 1):
        r = subprocess.run([pio, "test", "-e", name], capture_output=True, text=True, cwd=ROOT)
        status = "PASS" if r.returncode == 0 else "FAIL"
        print("[%d/%d] %-34s %s" % (i, total, name, status))
        if r.returncode != 0 or a.verbose:
            print(r.stdout.strip())
            if r.stderr.strip():
                print(r.stderr.strip())
        if r.returncode != 0:
            failed.append(name)
    print("\n%d/%d envs passed" % (total - len(failed), total))
    if failed:
        print("failed: " + " ".join(failed))
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# bare: hand off to the bare-metal tool
# ---------------------------------------------------------------------------


def cmd_bare(a):
    """Run test/bare.py with whatever followed `bare` on the command line.

    The bare-metal build is its own tool, because it answers a different question from the native suite. Its question is
    "what does an image owe that no library provides", and then if it runs on the part. This file calls it, and thus the
    harness stays the single launcher. Its arch table, its runtime list and its help are in one file, and not two.
    """
    import bare  # here, not at import time: bare.py imports this module

    return bare.main(a.rest)


def verify_units(names):
    """Each suite of each env of @p names, as test/verify/verify.py takes it."""
    import verify  # the caller puts its folder on the path

    envs = matrix_envs(TABLE)
    unity = os.path.relpath(unity_src(), ROOT).replace("\\", "/")
    units = []
    for name in names:
        entry = {key: inherited(envs, name, key) for key in ("flags", "src")}
        includes, defines = _flag_split(entry["flags"])
        sources = _resolve_src(entry["src"])
        for source in mmgr_sources() + arith_sources() + [MMGR_HOST_HOOKS, unity + "/unity.c"]:
            if source not in sources:
                sources.append(source)
        last = [source for source in idemip_sources() if source not in sources]
        for suite in suite_dirs(envs[name]):
            cases = [os.path.join(suite, one) for one in sorted(os.listdir(suite)) if one.endswith(".c")]
            cases = [one for one in cases if os.path.basename(one) != GENERATED_RUNNER]
            if not any("int main(" in open(one, encoding="utf-8").read() for one in cases):
                cases.append(generate_runner(suite))
            place = os.path.relpath(suite, ROOT).replace("\\", "/")
            files = sources + [os.path.relpath(one, ROOT).replace("\\", "/") for one in cases]
            paths = includes + ["-I" + unity, MMGR_HOST_HOOKS_INCLUDE, "-I" + place]
            forced = [word for word in owed_includes(files) if word != "-include"]
            units.append(verify.Unit(name, place, files, last, defines, paths, forced))
    return units


def cmd_verify(a):
    """Build each env with every toolchain here, and compare behavior, IR, lowering and disassembly.

    test/verify/verify.py does the work, and its docstring says what each part compares. The run is in
    build/verify-<stamp>.
    """
    sys.path.insert(0, os.path.join(ROOT, "test", "verify"))
    import verify  # its folder is on the path only now

    envs = matrix_envs(TABLE)
    of_module = [
        name
        for name in envs
        if envs[name].get("tests")
        and set(a.module) & set(_resolve_src(inherited(envs, name, "src")) if a.module else [])
    ]
    names = list(dict.fromkeys(a.envs + of_module))
    unknown = [name for name in names if name not in envs or not envs[name].get("tests")]
    if unknown or not names:
        print(
            "verify: "
            + ("no env with a suite: " + ", ".join(unknown) if unknown else "name an env, or a --module src/x.c")
        )
        return 2
    objdump = shutil.which("llvm-objdump")
    if objdump is None or not unity_src():
        print(
            "verify: llvm-objdump is not on PATH"
            if objdump is None
            else "verify: run `python test/harness.py libs` first"
        )
        return 1
    chains = [chain for chain in verify.toolchains() if not a.toolchain or chain.name in a.toolchain]
    folder = os.path.join(ROOT, "build", "verify-" + time.strftime("%Y%m%d-%H%M%S"))
    return verify.verify(ROOT, folder, verify_units(names), chains, objdump, a.jobs, not a.no_ghidra)


def cmd_bench(a):
    """Run test/performance_benching/bench.py with whatever followed `bench`.

    Same reason as `bare`: the microbenchmarks are their own matrix and their own tool, but a user does not need to know
    that to run them. With one entry point, a user learns only one way to drive the tests.
    """
    sys.path.insert(0, os.path.join(ROOT, "test", "performance_benching"))
    import bench  # here, not at import time: bench.py imports this module

    return bench.main(a.rest)


def keep_going(build):
    """The flag that makes the generator of this build directory continue after a failure, and how that generator names
    a target that it cannot build.

    `-- -k` is the form of make. The -k of ninja takes a count. Thus a bare `-k` makes ninja print its usage and build
    NOTHING. `cmake --build` then returns non-zero, and no file compiles.

    The failure scrape reads the output of both generators. If it does not, it finds no target name, and prints "0
    target(s) did not build". The ctest step then runs against the old binaries in the directory, and each stale binary
    passes. A build that does not occur must look different from a build that succeeds.
    """
    gen = ""
    cache = os.path.join(build, "CMakeCache.txt")
    if os.path.isfile(cache):
        with open(cache, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("CMAKE_GENERATOR:"):
                    gen = line.split("=", 1)[-1].strip()
                    break
    if "Ninja" in gen:
        return ["-k", "0"], r"^FAILED: .*?[/\\](\w+)\.dir[/\\]"
    return ["-k"], r"CMakeFiles/(\w+)\.dir/all\] Error"


def run_cmake(a):
    """Build the matrix with CMake and run it with ctest.

    Regenerates test/CMakeLists.txt from the matrix through tools/harness.py, and configures build/native if it is not
    there. It builds with the flag that continues after a failure, and thus one pass names every target that fails. It
    then runs ctest. A ctest name is a target name: <env>, or <env>__<suite> where an env runs several suites. Named
    envs select by that prefix.
    """
    tools = os.path.join(ROOT, "tools", "harness.py")
    build = os.path.join(ROOT, "build", "native")
    jobs = ["-j", str(a.jobs)] if a.jobs else ["-j"]

    r = subprocess.run([sys.executable, tools, "build", "cmake"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout + r.stderr)
        return r.returncode
    print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "test/CMakeLists.txt regenerated")

    # The build compiles every target of the matrix. Thus each suite of the matrix gets a runner that agrees with its
    # source.
    dirs = sorted({sd for e in matrix_envs(TABLE).values() for sd in suite_dirs(e) if os.path.isdir(sd)})
    for sd in refresh_stale_runners(dirs):
        print("runner generated again: " + sd)

    if not os.path.exists(os.path.join(build, "CMakeCache.txt")):
        # Name the generator when ninja is here. Without a name, CMake on Windows picks NMake Makefiles, also on a
        # machine with no Visual Studio and no nmake. The configure then fails with "CMAKE_C_COMPILER not set". Thus a
        # fresh clone cannot configure through this command. Where ninja is not there, the default of CMake stays.
        gen = ["-G", "Ninja"] if shutil.which("ninja") else []
        r = subprocess.run(["cmake", "-S", os.path.join(ROOT, "test"), "-B", build] + gen, cwd=ROOT)
        if r.returncode != 0:
            return r.returncode

    keep, broke_re = keep_going(build)
    r = subprocess.run(
        ["cmake", "--build", build] + jobs + ["--"] + keep, cwd=ROOT, capture_output=not a.verbose, text=True
    )
    built = r.returncode == 0
    if r.returncode != 0:
        out = (r.stdout or "") + (r.stderr or "")
        broke = sorted(set(re.findall(broke_re, out, re.M)))
        if broke:
            print("%d target(s) did not build: %s" % (len(broke), " ".join(broke)))
        else:
            # The build failed and named no target. A message "0 target(s) did not build" here reads as success. The
            # ctest step then runs against the old binaries in the directory, and a stale image passes. Show the real
            # output of the build.
            print("the build FAILED and named no target - its last lines:")
            for line in out.strip().splitlines()[-8:]:
                print("    " + line)
        print("  cmake --build build/native %s -- %s     to read the errors" % (" ".join(jobs), " ".join(keep)))

    cmd = ["ctest", "--test-dir", build, "--output-on-failure"] + jobs
    if a.envs:
        cmd += ["-R", "^(%s)(__|$)" % "|".join(re.escape(n) for n in a.envs)]
    rc = subprocess.run(cmd, cwd=ROOT).returncode

    # ctest still runs after a failed build, because the list of suites that pass is useful. The build continues after a
    # failure, and thus most of them build. But the verdict of ctest is not the verdict of the run. A target that does
    # not build leaves the binary from the LAST build, and ctest passes it. The code of ctest alone can say "100% tests
    # passed" for a tree that does not compile.
    if not built and rc == 0:
        print("\nthe suites that were built passed, but the build itself failed - see above.")
        return 1
    return rc


def cmd_run(a):
    if a.add_tracefile and not a.coverage:
        print("error: --add-tracefile adds to the coverage report, and so it needs --coverage")
        return 2
    if a.keep_dir and not a.coverage:
        print("error: --keep-dir keeps the coverage of each env, and so it needs --coverage")
        return 2
    if a.pio:
        return run_pio(a)
    # --debug, --coverage and --report-out each read one env's own build or its own Unity output,
    # which only the direct compile below produces.
    if not (a.direct or a.debug or a.coverage or a.report_out):
        return run_cmake(a)
    with open(TABLE, encoding="utf-8") as f:
        table = json.load(f)["envs"]
    names = a.envs or [n for n, e in table.items() if e.get("tests") and n not in NEVER_SELECT]
    envs = matrix_envs(TABLE)
    gc = None
    if a.coverage:
        gc = gcovr_cmd()
        if not gc:
            print("error: no gcovr (tried `-m gcovr` on this interpreter, python3, python, and PATH)")
            return 3
        shutil.rmtree(os.path.join(ROOT, COV_REPORTS), ignore_errors=True)
        shutil.rmtree(os.path.join(ROOT, COV_BUILD), ignore_errors=True)
    failed = []
    cov_failed = []
    unbuilt = []
    results = []
    n_pass = n_fail = 0
    t0 = time.time()
    total = len(names)
    unknown = [name for name in names if name not in envs]
    for name in unknown:
        print("unknown env: %s" % name)
        failed.append(name)
    known = [name for name in names if name in envs]
    # The harness writes each runner once, before any env builds. Envs share suites, and a runner that one env rewrites
    # while another compiles it is a torn file. Each suite directory has its own runner. Thus the harness writes the
    # runners in parallel.
    dirs = []
    for name in known:
        for sd in suite_dirs(envs[name]):
            if sd not in dirs and os.path.isdir(sd):
                dirs.append(sd)

    def runner_of(sd):
        cases = [f for f in sorted(os.listdir(sd)) if f.endswith(".c") and f != GENERATED_RUNNER]
        has_main = any("int main(" in open(os.path.join(sd, f), encoding="utf-8").read() for f in cases)
        return None if has_main else generate_runner(sd)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        runners = dict(zip(dirs, pool.map(runner_of, dirs)))
    # The envs build, run and measure in parallel, as ctest runs the CMake build. Each env has its own objects, .gcda
    # files, binary and tracefile. The workers share the -j count. Thus a run of few envs compiles each env wide.
    workers = max(1, min(a.jobs, len(known)))
    per_env = max(1, a.jobs // workers)
    keep_dir = os.path.join(ROOT, a.keep_dir) if a.keep_dir else None
    toolchain = toolchain_id(gc) if keep_dir else ""
    memo = {}
    kept = set()

    def one(name):
        # An env whose stamp holds compiles the same text as the kept build. Thus its kept tracefile and its kept
        # Unity output are this run's measurement, and the env does not build again.
        out = kept_run(keep_dir, name, envs[name], toolchain, memo) if keep_dir else None
        if out is not None:
            os.makedirs(os.path.join(ROOT, COV_REPORTS), exist_ok=True)
            shutil.copyfile(os.path.join(keep_dir, name + ".json"), os.path.join(ROOT, COV_REPORTS, name + ".json"))
            kept.add(name)
            return 0, out, True, True
        rc, out = build_and_run(name, envs[name], per_env, a.keep or a.debug, a.verbose, a.debug, a.coverage, runners)
        built = "BUILD FAILED" not in out
        # An env that did not build measured nothing. That is the same as no tracefile from gcovr, for each message
        # that gcovr gives for an empty build.
        measured = not a.coverage or (built and cov_one(gc, name))
        # Only a pass is kept. An env that fails builds again at each run, until it passes.
        if keep_dir and rc == 0 and built and measured:
            keep_run(keep_dir, name, envs[name], out, toolchain, memo)
        return rc, out, built, measured

    outcome = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(one, name): name for name in known}
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            name = futures[fut]
            rc, out, built, measured = fut.result()
            outcome[name] = (rc, out, built, measured)
            state = ("PASS" if rc == 0 else "FAIL") + (" (kept)" if name in kept else "")
            print("[%d/%d] %-34s %s" % (i, len(known), name, state), flush=True)
            if rc != 0 or a.verbose:
                print(out, flush=True)
            if not measured:
                print("  ERROR: gcovr produced no coverage report for %s" % name, file=sys.stderr)
    # The record keeps the order of the matrix, whatever order the envs finished in.
    for name in known:
        rc, out, built, measured = outcome[name]
        if rc != 0:
            failed.append(name)
        if not built:
            unbuilt.append(name)
        if not measured:
            cov_failed.append(name)
        if a.report_out:
            by_suite = {}
            for suite, test, st in parse_unity(out):
                by_suite.setdefault(suite, []).append((test, st))
                n_pass += st == "PASS"
                n_fail += st == "FAIL"
            for suite, cases in by_suite.items():
                results.append((name, suite, cases))
    print("\n%d/%d envs passed" % (total - len(failed), total))
    if keep_dir:
        print("%d envs used their kept measurement, and %d built" % (len(kept), len(known) - len(kept)))
        prune_kept(keep_dir, set(envs))
    if failed:
        print("failed: " + " ".join(failed))
    if a.report_out:
        write_report(a.report_out, results, total, n_pass, n_fail, int(time.time() - t0), unbuilt)
        print("Report written: %s" % a.report_out)
    if a.coverage:
        # A per-env tracefile that is not there, with no message, is the worst failure here, because the merge only
        # unions. Thus an env that stops its part keeps its files at the last value of the baseline, and does not lower
        # the number. Refuse the merge, and do not publish that.
        if cov_failed:
            print(
                "ERROR: no coverage report from %d env(s): %s" % (len(cov_failed), " ".join(cov_failed)),
                file=sys.stderr,
            )
            print("Refusing to merge - a partial merge would silently freeze those files' coverage.", file=sys.stderr)
            shutil.rmtree(os.path.join(ROOT, COV_REPORTS), ignore_errors=True)
            return 3  # distinct from a test failure: the caller may commit a report but not this
        # A named tracefile that is not there is a measurement that did not happen. Thus refuse the merge for it too.
        for extra in a.add_tracefile:
            source = os.path.join(ROOT, extra)
            if not os.path.isfile(source) or os.path.getsize(source) == 0:
                print("ERROR: the tracefile %s is not there - refusing to merge" % extra, file=sys.stderr)
                shutil.rmtree(os.path.join(ROOT, COV_REPORTS), ignore_errors=True)
                return 3
            added = os.path.join(ROOT, COV_REPORTS, "added_" + os.path.basename(extra))
            shutil.copyfile(source, added)
            stable_branches(added)
        if not cov_merge(gc, a.coverage_out):
            return 3
        shutil.rmtree(os.path.join(ROOT, COV_REPORTS), ignore_errors=True)
        print("Coverage written: %s" % a.coverage_out)
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _subcommands(parser):
    """{name: subparser} for a parser's one subparser group."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


CORE_SETUP = findroot.at("test/core_setup")


def _brief_of(path):
    """The file's own @brief, which is where every file under core_setup says what it supplies."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
    except OSError:
        return ""
    m = re.search(r"@brief\s+(.+)", head)
    if not m:
        return ""
    text = m.group(1).strip()
    # A brief that wraps continues on the next comment line until the first blank one.
    for line in head[m.end() :].split("\n")[1:]:
        line = line.strip().lstrip("*").strip()
        if not line or line.startswith("@"):
            break
        text += " " + line
    return " ".join(text.split())


def print_core_setup_tree(width=96):
    """The core_setup tree and what each file supplies.

    The tree src/ reaches this layer only through protocore_config.h. Thus nothing under src/ names a path here, and a
    call site does not show the arms that a build links. This list shows them. It has the platform and board profiles
    that identify the die, and the register drivers that own each accelerator. It also has the host arms that answer the
    same contracts in software. Thus an accelerated arm can run, and has tests, off target.
    """
    print("test/core_setup/ - the platform layer, reached from src/ only through protocore_config.h")
    for dirpath, dirnames, filenames in os.walk(CORE_SETUP):
        dirnames.sort()
        rel = os.path.relpath(dirpath, ROOT).replace("\\", "/")
        names = sorted(f for f in filenames if f.endswith((".c", ".h", ".cpp", ".S")))
        if not names:
            continue
        depth = rel.count("/")
        print("\n%s%s/" % ("  " * depth, rel.rsplit("/", 1)[-1] if depth else rel))
        pad = "  " * (depth + 1)
        wide = max(len(n) for n in names)
        for n in names:
            brief = _brief_of(os.path.join(dirpath, n))
            room = width - len(pad) - wide - 3
            if len(brief) > room > 3:
                brief = brief[: room - 3] + "..."
            print("%s%-*s   %s" % (pad, wide, n, brief))


def cmd_help(a):
    """Every command's own help in one call, or one command's.

    `-h` prints usage one level at a time. Thus, to read the whole surface, you call it one time for each subcommand,
    through three levels of nested groups. This prints all of it, and the core_setup tree after it, because that layer
    is invisible from any call site under src/.
    """
    subs = _subcommands(build_parser())
    if a.command:
        if a.command not in subs:
            print("no such command: %s (try `harness.py help`)" % a.command, file=sys.stderr)
            return 2
        subs[a.command].print_help()
        for name, nested in sorted(_subcommands(subs[a.command]).items()):
            print("\n### harness.py %s %s" % (a.command, name))
            print(nested.format_help().strip())
        return 0
    print(__doc__.strip())
    for name in sorted(subs):
        print("\n" + "-" * 78)
        print("### harness.py %s" % name)
        print(subs[name].format_help().strip())
        for nested_name, nested in sorted(_subcommands(subs[name]).items()):
            print("\n  ### harness.py %s %s" % (name, nested_name))
            print(nested.format_help().strip())
    print("\n" + "-" * 78)
    print_core_setup_tree()
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="harness.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="group", required=True)

    p = sub.add_parser("help", help="every command's help in one call, or one command's")
    p.add_argument("command", nargs="?")
    p.set_defaults(fn=cmd_help)

    # env ---------------------------------------------------------------
    env = sub.add_parser(
        "env",
        help="the native test matrix",
        description="Every mutation of test/test_matrix.json goes through one of these. NEVER "
        "rewrite the file with json.dump - a whole-file re-render is valid JSON and reformats all "
        "400 envs, so the diff stops naming what changed. If the change you need has no subcommand "
        "here, add one; a script that must touch the table imports this module and calls "
        "splice_replace / splice_after / splice_remove then write_verified.",
    ).add_subparsers(dest="cmd", required=True)

    p = env.add_parser("add", help="splice a new env into the matrix")
    p.add_argument("name")
    p.add_argument("--after", required=True, help="env to insert after")
    p.add_argument("--tests", nargs="+", default=[], help="test_filter entries; derived from --src when omitted")
    p.add_argument("--clone", help="env whose flags and src to COPY (the new env stands alone)")
    p.add_argument(
        "--base",
        help="stack env to EXTEND (e.g. native_stack_l46): its flags and build_src_filter are "
        "inherited through the ini, so the new env states only what it adds. Use this, not "
        "--clone, when the module needs a whole stack built around it.",
    )
    p.add_argument("--src", action="extend", nargs="*", default=[], help="repo-relative .c paths to build")
    # Attached form, one per flag: --flags=-DPROTOCORE_ENABLE_X=1 (a bare -D reads as an option).
    p.add_argument("--flags", action="append", default=[], metavar="=-DNAME=VALUE")
    p.add_argument("--extra-scripts", action="extend", nargs="*", default=[], dest="extra_scripts")
    p.add_argument("--desc", default="")
    p.add_argument("--only", action="store_true", help="build only --src, nothing else")
    p.set_defaults(fn=cmd_env_add)

    p = env.add_parser("update", help="change an existing env")
    p.add_argument("name")
    p.add_argument("--src", action="extend", nargs="*", default=[], help="repo-relative .c paths to add")
    p.add_argument("--drop-src", action="extend", nargs="*", default=[], dest="drop_src")
    # A flag value starts with '-', which argparse reads as an option. Thus these take one value at a
    # time in the attached form: --flags=-DPROTOCORE_ENABLE_MNT=1, repeated per flag.
    p.add_argument("--flags", action="append", default=[], metavar="=-DNAME=VALUE")
    p.add_argument("--drop-flags", action="append", default=[], dest="drop_flags", metavar="=-DNAME=VALUE")
    p.add_argument("--tests", action="extend", nargs="*", default=[])
    p.add_argument("--drop-tests", action="extend", nargs="*", default=[], dest="drop_tests")
    p.add_argument("--extra-scripts", action="extend", nargs="*", default=[], dest="extra_scripts")
    p.add_argument("--drop-extra-scripts", action="extend", nargs="*", default=[], dest="drop_extra_scripts")
    p.add_argument("--desc", default=None)
    p.add_argument(
        "--base",
        default=None,
        help="stack env to EXTEND from now on (e.g. native_stack_http): its flags and "
        "build_src_filter are inherited through the ini, so this env states only what it adds. "
        'Pass "" to stand alone again. Use this when a module stops being gated out and starts '
        "needing the stack built around it.",
    )
    p.set_defaults(fn=cmd_env_update)

    p = env.add_parser(
        "addsrc",
        help="add the same deps to every env that builds a given .c",
        description="A module that starts taking a borrow needs the pool, the arena and the "
        "platform in every env that already builds it. This adds them everywhere in one splice, "
        "so no session has to write a script that rewrites the table.",
    )
    p.add_argument("builds", help="the .c whose envs get the deps, e.g. udp/client/client.c")
    p.add_argument("--dep", action="extend", nargs="+", required=True, help="repo-relative .c paths to add")
    p.set_defaults(fn=cmd_env_addsrc)

    p = env.add_parser(
        "addflag",
        help="add the same flags to every env that builds a given .c",
        description="Giving a module its enable gate is this: the header wraps in "
        "PROTOCORE_ENABLE_<X>, which defaults off, so every env that was compiling the module "
        "without naming it has to start naming it. One splice, not a script.",
    )
    p.add_argument("builds", help="the .c whose envs get the flags, e.g. codec/multipart/multipart.c")
    p.add_argument(
        "--flag",
        action="append",
        required=True,
        metavar="=-DNAME=VALUE",
        help="attached form, one per flag: --flag=-DPROTOCORE_ENABLE_MULTIPART=1 (a bare -D reads as an option)",
    )
    p.set_defaults(fn=cmd_env_addflag)

    p = env.add_parser("remove", help="cut envs out of the matrix")
    p.add_argument("name", nargs="+")
    p.add_argument("--force", action="store_true", help="remove even if a suite stops running anywhere")
    p.add_argument("-v", "--verbose", action="store_true", help="print each env's suites and where they still run")
    p.set_defaults(fn=cmd_env_remove)

    p = env.add_parser("gen", help="regenerate platformio.ini from the matrix")
    p.add_argument("--check", action="store_true", help="exit 1 if the ini is out of date (no write)")
    p.set_defaults(fn=cmd_env_gen)

    p = env.add_parser("select", help="map changed files to the envs they affect")
    p.add_argument("--full", action="store_true", help="force FULL regardless of the diff")
    p.add_argument("--changed-file", action="append", default=[], help="a changed path (repeatable)")
    p.add_argument(
        "--base",
        help="diff base git ref; enables content-aware classification of "
        "protocore_config.h / test_matrix.json / platformio.ini",
    )
    p.add_argument("--head", help="diff head git ref for the NEW content (default: the working tree)")
    p.set_defaults(fn=cmd_env_select)

    p = env.add_parser("list", help="print the envs the matrix defines")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--bases-only", action="store_true")
    p.add_argument("--targets-only", action="store_true")
    p.set_defaults(fn=cmd_env_list)

    p = env.add_parser("deps", help="rebuild test/dep_graph.json from the compiler include closure")
    p.add_argument("envs", nargs="*")
    p.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    p.add_argument("--progress", action="store_true")
    p.set_defaults(fn=cmd_env_deps)

    # run ---------------------------------------------------------------
    b = sub.add_parser(
        "bare",
        help="hand off to test/bare.py: cross-compile the core, and boot it on the part",
        description="Everything after `bare` is passed to test/bare.py unread, so its "
        "own surface is the authority: `harness.py bare help`.",
        add_help=False,
    )
    b.add_argument("rest", nargs=argparse.REMAINDER, metavar="...")
    b.set_defaults(fn=cmd_bare)

    b = sub.add_parser(
        "bench",
        help="hand off to test/performance_benching/bench.py: the microbenchmark matrix",
        description="Everything after `bench` is passed to bench.py unread, so its "
        "own surface is the authority: `harness.py bench help`.",
        add_help=False,
    )
    b.add_argument("rest", nargs=argparse.REMAINDER, metavar="...")
    b.set_defaults(fn=cmd_bench)

    p = sub.add_parser("verify", help="each env built by every toolchain here: behavior, IR, lowering, disassembly")
    p.add_argument("envs", nargs="*", help="the envs to verify")
    p.add_argument("--module", action="append", default=[], metavar="src/x.c", help="each env that builds this source")
    p.add_argument("--toolchain", action="append", choices=["clang", "gcc", "clang-cl", "msvc"], help="this one alone")
    p.add_argument("--no-ghidra", action="store_true", help="leave out the decompile of Ghidra")
    p.add_argument("-j", "--jobs", type=int, default=2, help="the compiles at a time")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser(
        "run",
        help="build the matrix with CMake and run it with ctest",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "This calls `tools/harness.py build cmake`, builds build/native keep-going, and runs\n"
            "ctest - 0.06 s per test, and an incremental build. It is what to reach for.\n"
            "\n"
            "  harness.py run                          the whole matrix\n"
            "  harness.py run native_telnet            one env (and every suite it runs)\n"
            "\n"
            "driving one env's binary by hand:\n"
            "  harness.py run --debug <env>            build -g -O0; the binary stays at\n"
            "                                         .pio/native/<env>.exe\n"
            "  .pio/native/<env>.exe                   run it directly and read its output\n"
            "  gdb -batch -ex run -ex bt .pio/native/<env>.exe\n"
            "                                         backtrace where it died\n"
            "\n"
            "A crash reports as exit=3221225477 (0xC0000005) with no Unity output, because the\n"
            "process dies before the first case prints. The backtrace names the line; the frame\n"
            "above it is usually the caller that handed over the wrong buffer.\n"
        ),
    )
    p.add_argument("envs", nargs="*")
    p.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--keep", action="store_true", help="leave the built binaries in .pio/native")
    p.add_argument("--debug", action="store_true", help="build -g -O0 and keep the binary, for gdb")
    p.add_argument(
        "--coverage", action="store_true", help="instrument, gcovr each env, union into the SonarQube coverage report"
    )
    p.add_argument(
        "--coverage-out",
        default="test/coverage.xml",
        help="where --coverage writes the report (default test/coverage.xml)",
    )
    p.add_argument(
        "--add-tracefile",
        action="append",
        default=[],
        metavar="JSON",
        help="with --coverage: a gcovr JSON tracefile to union with the envs, such as one of host-coverage",
    )
    p.add_argument(
        "--keep-dir",
        metavar="DIR",
        help="with --coverage: keep each env's measurement here, and use it again while its inputs are the same",
    )
    p.add_argument("--report-out", metavar="PATH", help="write the run's TEST_REPORT.md here")
    p.add_argument("--pio", action="store_true", help="run the envs through `pio test` instead")
    p.add_argument(
        "--direct",
        action="store_true",
        help="compile each env here instead of through CMake; --debug, --coverage and --report-out imply it",
    )
    p.set_defaults(fn=cmd_run, group="run", cmd="")

    # runners / keys / report -------------------------------------------
    runners = sub.add_parser(
        "runners", help="the bridge to Unity's generate_test_runner.rb - what makes a suite runnable"
    ).add_subparsers(dest="cmd", required=True)
    p = runners.add_parser(
        "gen",
        help="write a suite's unity_runner.c",
        description="Run Unity's generate_test_runner.rb over a suite's source and write "
        "unity_runner.c beside it. This is step 2 of writing a test (see `harness.py help`): the "
        "generator registers file-scope `void test_<case>(void)` and nothing else, so any function "
        "that only looks like a case is named here rather than silently never running.",
    )
    p.add_argument("suite", nargs="+", help="suite directories, repo-relative")
    p.set_defaults(fn=cmd_runners_gen)

    p = sub.add_parser(
        "libs",
        help="install the host build's libraries (Unity) into .pio/libdeps/host",
    )
    p.set_defaults(fn=cmd_libs)

    p = sub.add_parser(
        "host-coverage",
        help="build host examples for gcov, run their checks on the TAP device, and write their tracefiles",
    )
    p.add_argument("example", nargs="+", help="the directory names under examples/host, such as SSH")
    p.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    p.set_defaults(fn=cmd_host_coverage)

    keys = sub.add_parser("keys", help="test key provisioning").add_subparsers(dest="cmd", required=True)
    p = keys.add_parser("ensure")
    p.add_argument("--force", action="store_true", help="regenerate even when one is present")
    p.set_defaults(fn=cmd_keys_ensure)

    readme = sub.add_parser("readme", help="test/README.md generated sections").add_subparsers(
        dest="cmd", required=True
    )
    p = readme.add_parser("gen")
    p.add_argument("--check", action="store_true", help="exit 1 if the generated sections are stale")
    p.set_defaults(fn=cmd_readme_gen)

    report = sub.add_parser("report", help="TEST_REPORT.md operations").add_subparsers(dest="cmd", required=True)
    p = report.add_parser("merge")
    p.add_argument("committed")
    p.add_argument("partial")
    p.add_argument("out")
    p.set_defaults(fn=cmd_report_merge)
    p = report.add_parser("stable")
    p.add_argument("path")
    p.set_defaults(fn=cmd_report_stable)
    return ap


def main():
    a = build_parser().parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
