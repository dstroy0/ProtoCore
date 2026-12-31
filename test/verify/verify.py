# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""harness.py verify: each env built by every toolchain on this host, its behavior and its lowering compared.

An env of test/test_matrix.json names the sources of a module, its flags and its suite. For each env, and for each
toolchain that is present:

```
  behavior   The suite runs on the library as that toolchain builds it. Each toolchain must give the same cases.
  ir         For clang alone, the objects come from the LLVM IR of the module. Their instructions must be the same.
  gimple     For gcc alone, the optimized GIMPLE of the module goes beside the disassembly.
  disasm     llvm-objdump gives a listing and a count of instructions for each function.
  ghidra     Ghidra in WSL gives a .c file for each function.
```

One run is one folder, build/verify-<stamp>/<env>/<toolchain>/. The functions.tsv of an env has the count of instructions
of each function for each toolchain. A function that one toolchain lowers in another way then shows in one table.

test/verify/verify.py of MMgr has the same parts for the modules of MMgr, and it has the script for Ghidra.
"""

import concurrent.futures
import functools
import hashlib
import os
import re
import shutil
import subprocess

GHIDRA = "~/ghidra/ghidra_12.1.2_PUBLIC/support/analyzeHeadless"
GHIDRA_SCRIPTS = ("deps", "MMgr", "test", "verify")
VCVARS = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
# Unity takes its noreturn from stdnoreturn.h, and that macro stops the headers of Windows
DEFINES = ("_CRT_SECURE_NO_WARNINGS", "UNITY_NORETURN=_Noreturn")
RUN_LIMIT_S = 300
# A run takes minutes. Thus each line shows at once
print = functools.partial(print, flush=True)
CASE = re.compile(r":\d+:([A-Za-z_]\w*):(PASS|FAIL|IGNORE)")


def run_tool(cmd, env=None, cwd=None, limit=None):
    """Run a tool with no input. A program past its limit gives the exit code 124."""
    try:
        return subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            env=env,
            cwd=cwd,
            timeout=limit,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "no end after %d s" % limit)


class Toolchain(object):
    """One compiler: how to call it, how it names an object, and how it links."""

    def __init__(self, name, cc, style, extra, env=None):
        self.name = name
        self.cc = cc
        self.style = style
        self.extra = extra
        self.env = env

    def present(self):
        path = self.env.get("PATH", self.env.get("Path")) if self.env else None
        return shutil.which(self.cc, path=path) is not None

    def object_of(self, folder, source):
        """The object of @p source. It has the whole path in its name, because two sources can have one base name."""
        stem = os.path.splitext(source)[0].replace("/", "_").replace("\\", "_")
        return os.path.join(folder, stem + (".obj" if self.style == "msvc" else ".o"))

    def command(self, unit, source, out, extra=()):
        """The compile of one source of @p unit."""
        if self.style == "msvc":
            cmd = [self.cc, "/nologo", "/c", "/std:c11", "/O2", "/Z7"] + self.extra + ["/D" + one for one in DEFINES]
            cmd += ["/I" + path[2:] for path in unit.includes] + ["/D" + define[2:] for define in unit.defines]
            cmd += ["/FI" + header for header in unit.forced]
            return cmd + list(extra) + ["/Fo" + out, source]
        cmd = [self.cc, "-c", "-std=c11", "-O2", "-g", "-D_POSIX_C_SOURCE=200809L"] + ["-D" + one for one in DEFINES]
        cmd += self.extra + unit.includes + unit.defines
        for header in unit.forced:
            cmd += ["-include", header]
        return cmd + list(extra) + ["-o", out, source]

    def link(self, root, objects, out):
        """Link through a file of arguments, because a command line of Windows has a limit."""
        names = out + ".rsp"
        with open(names, "w", encoding="utf-8") as fh:
            fh.write("\n".join('"%s"' % obj.replace("\\", "/") for obj in objects) + "\n")
        if self.style == "msvc":
            cmd = [self.cc, "/nologo", "/Fe" + out, "@" + names, "synchronization.lib"]
        else:
            libraries = ["-lsynchronization"] if os.name == "nt" else ["-lm", "-lpthread"]
            cmd = [self.cc, "-o", out, "@" + names.replace("\\", "/")] + libraries
        return run_tool(cmd, self.env, root)


class Unit(object):
    """One suite of one env: its sources, its flags, and the sources of src/ that the run compares.

    @c last has the sources of idemIP. They take most of the time, and thus a build has them only where the link needs them.
    """

    def __init__(self, name, suite, sources, last, defines, includes, forced):
        self.last = last
        self.name = name
        self.suite = suite
        self.sources = sources
        self.defines = defines
        self.includes = includes
        self.forced = forced
        self.module = [source for source in sources if source.startswith("src/")]


def msvc_env():
    """The environment that vcvars64 sets. cl needs it for its headers and its libraries."""
    if os.name != "nt" or not os.path.isfile(VCVARS):
        return None
    done = subprocess.run('cmd /c ""%s" >nul && set"' % VCVARS, capture_output=True, text=True, shell=True)
    pairs = (line.partition("=") for line in done.stdout.splitlines() if "=" in line)
    return {key: value for key, _, value in pairs} or None


def toolchains():
    """Each compiler that a run can use."""
    # On PE-COFF, a reference to a weak default has the offset of that default in its section. With one section for each
    # definition, that offset is 0
    sections = ["-ffunction-sections", "-fdata-sections"] if os.name == "nt" else []
    env = msvc_env()
    return [
        Toolchain("clang", "clang", "gnu", []),
        Toolchain("gcc", "gcc", "gnu", sections),
        Toolchain("clang-cl", "clang-cl", "msvc", ["/clang:-std=c11"], env),
        Toolchain("msvc", "cl", "msvc", ["/experimental:c11atomics"], env),
    ]


def disassembled(objdump, obj):
    """The instructions of each function of @p obj, with no address in them."""
    said = run_tool([objdump, "-d", "--no-show-raw-insn", "--no-leading-addr", obj]).stdout
    functions = {}
    name = None
    for line in said.splitlines():
        head = re.match(r"\s*(?:[0-9a-f]+\s+)?<([^>]+)>:$", line.rstrip())
        if head:
            name = head[1]
            functions[name] = []
        elif name and line[:1].isspace() and line.strip():
            text = re.sub(r"\b0x[0-9a-f]+\b|<[^>]*>", "#", line)
            functions[name].append(" ".join(text.split()))
    return functions


def wsl_path(path):
    path = os.path.abspath(path).replace("\\", "/")
    return "/mnt/%s%s" % (path[0].lower(), path[2:]) if re.match(r"[A-Za-z]:", path) else path


def ghidra_decompiled(root, obj, out):
    """Decompile each function of @p obj into @p out. Gives (it worked, the count of instructions of each function)."""
    project = os.path.join(out, "project")
    os.makedirs(project, exist_ok=True)
    call = "%s '%s' verify -import '%s' -scriptPath '%s' -postScript DecompileAll.java '%s' -deleteProject" % (
        GHIDRA,
        wsl_path(project),
        wsl_path(obj),
        wsl_path(os.path.join(root, *GHIDRA_SCRIPTS)),
        wsl_path(out),
    )
    done = run_tool((["wsl", "-e"] if os.name == "nt" else []) + ["bash", "-lc", call])
    table = os.path.join(out, "functions.tsv")
    if done.returncode or not os.path.isfile(table):
        return False, {}
    with open(table, encoding="utf-8") as fh:
        rows = [row.split("\t") for row in fh.read().splitlines()[1:]]
    return True, {row[0]: int(row[3]) for row in rows if len(row) > 3}


def cases_of(done):
    """The cases of a run of a suite, each one with its result."""
    return dict(CASE.findall(done.stdout))


class Run(object):
    """One run over some units. It keeps what is wrong, and the report says it at the end."""

    def __init__(self, root, folder, objdump, jobs, use_ghidra):
        self.root = root
        self.folder = folder
        self.objdump = objdump
        self.jobs = jobs
        self.use_ghidra = use_ghidra
        self.failures = []

    def fail(self, unit, chain, text):
        self.failures.append("%s %s: %s" % (unit.name, chain, text))

    def shared(self, unit, chain):
        """The folder for the objects of the dependencies. The units with the same flags have one folder."""
        # The include directory of the suite is the last one, and no dependency reads it
        flags = "\\0".join(unit.defines + unit.includes[:-1] + unit.forced)
        folder = os.path.join(self.folder, "library", chain.name, hashlib.sha256(flags.encode()).hexdigest()[:12])
        os.makedirs(folder, exist_ok=True)
        return folder

    def compile_all(self, unit, chain, folder, sources):
        """Compile @p sources. Gives the objects, or None where one source does not compile."""
        os.makedirs(folder, exist_ok=True)
        library = self.shared(unit, chain)
        every = [
            (source, chain.object_of(library if source.startswith("deps/") else folder, source)) for source in sources
        ]
        pairs = [pair for pair in every if not os.path.isfile(pair[1])]
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.jobs) as pool:
            done = list(pool.map(lambda pair: run_tool(chain.command(unit, *pair), chain.env, self.root), pairs))
        broken = [(pair[0], one) for pair, one in zip(pairs, done) if one.returncode]
        for source, one in broken[:3]:
            lines = [line for line in (one.stdout + one.stderr).splitlines() if "error" in line]
            print("  %-9s does not compile %s\n      %s" % (chain.name, source, "\n      ".join(lines[:4])))
        if broken:
            self.fail(unit, chain.name, "%d of %d sources do not compile" % (len(broken), len(pairs)))
            return None
        return [obj for _, obj in every]

    def objects_of(self, unit, chain, folder):
        """The objects of @p unit that link, or None. The objects of idemIP come where the link does not work without them."""
        objects = self.compile_all(unit, chain, folder, unit.sources)
        if objects is None or not unit.last:
            return objects
        if chain.link(self.root, objects, os.path.join(folder, "suite.exe")).returncode == 0:
            return objects
        last = self.compile_all(unit, chain, folder, unit.last)
        return None if last is None else objects + last

    def stand_ins(self, chain, names, program):
        """An object with a function for each of @p names that stops the program.

        The linker of MSVC wants each name of a table that no code uses. The other linkers take such a table out.
        """
        source = program + ".absent.c"
        with open(source, "w", encoding="utf-8") as fh:
            fh.write("".join("void %s(void)\n{\n    __fastfail(7);\n}\n" % name for name in names))
        run_tool([chain.cc, "/nologo", "/c", "/Fo" + source + ".obj", source], chain.env, self.root)
        return [source + ".obj"]

    def play(self, unit, chain, label, objects, program):
        """Link and run the suite. Gives its cases, or None where it does not link."""
        linked = chain.link(self.root, objects, program)
        absent = sorted(set(re.findall(r"LNK20(?:01|19): unresolved external symbol (\w+)", linked.stdout)))
        if linked.returncode and absent:
            linked = chain.link(self.root, objects + self.stand_ins(chain, absent, program), program)
            print(
                "  %-9s %d names of unused tables have a stand-in, and a call of one ends the program"
                % (chain.name, len(absent))
            )
        if linked.returncode:
            lines = [line for line in (linked.stdout + linked.stderr).splitlines() if line.strip()]
            print("  %-9s %s does not link\n      %s" % (chain.name, label, "\n      ".join(lines[:6])))
            self.fail(unit, chain.name, "%s does not link" % label)
            return None
        played = run_tool([program], None, self.root, RUN_LIMIT_S)
        cases = cases_of(played)
        bad = sorted(case for case, result in cases.items() if result == "FAIL")
        good = played.returncode == 0 and bool(cases) and not bad
        print("  %-9s %-9s %s, %d cases" % (chain.name, label, "ok" if good else "FAILED", len(cases)))
        if not good:
            why = ", ".join(bad[:6]) or (played.stderr.strip()[:200] or "exit %d" % played.returncode)
            self.fail(unit, chain.name, "%s: %s" % (label, why))
        return cases

    def listings(self, unit, chain, folder, counts):
        """Write the listing of each object of the module, and count the instructions of each function."""
        for source in unit.module:
            obj = chain.object_of(folder, source)
            if chain.name == "gcc":
                gimple = os.path.join(folder, "gimple")
                os.makedirs(gimple, exist_ok=True)
                extra = ["-fdump-tree-optimized", "-dumpdir", gimple + os.sep]
                run_tool(chain.command(unit, source, os.path.join(gimple, "dump.o"), extra), chain.env, self.root)
            listing = disassembled(self.objdump, obj)
            with open(obj + ".dis", "w", encoding="utf-8") as fh:
                for function, lines in sorted(listing.items()):
                    fh.write("%s:\n%s\n\n" % (function, "\n".join("    " + line for line in lines)))
            for function, lines in listing.items():
                counts.setdefault((source, function), {})[chain.name] = len(lines)
            if self.use_ghidra:
                done, found = ghidra_decompiled(self.root, obj, obj + ".ghidra")
                if not done:
                    self.fail(unit, chain.name, "Ghidra does not decompile %s" % source)
                for function, number in found.items():
                    counts.setdefault((source, function), {})[chain.name + ":ghidra"] = number

    def through_ir(self, unit, clang, folder, objects):
        """Lower each source of the module from its IR, compare it with the direct compile, and run the suite on it."""
        place = os.path.join(self.folder, unit.name, "clang-ir")
        os.makedirs(place, exist_ok=True)
        lowered = {}
        differ = []
        for source in unit.module:
            direct = clang.object_of(folder, source)
            out = clang.object_of(place, source)
            text = os.path.splitext(out)[0] + ".ll"
            # The code generator breaks ties by the use lists, and the text has them only on request
            uses = ["-S", "-emit-llvm", "-Xclang", "-emit-llvm-uselists"]
            run_tool(clang.command(unit, source, text, uses), None, self.root)
            # The optimizer made this IR. A second pass of it makes another program, and thus only the generator runs
            again = ["clang", "-c", "-O2", "-g", "-Xclang", "-disable-llvm-passes", text, "-o", out]
            if run_tool(again).returncode:
                differ.append("%s (no object)" % source)
                continue
            lowered[direct] = out
            one, other = disassembled(self.objdump, direct), disassembled(self.objdump, out)
            differ += [name for name in sorted(set(one) | set(other)) if one.get(name) != other.get(name)]
        print(
            "  clang     ir        %s"
            % (
                "DIFFERS in %d functions: %s" % (len(differ), ", ".join(differ[:6]))
                if differ
                else "ok, as the direct compile"
            )
        )
        if differ:
            self.fail(unit, "clang", "the IR lowers in another way in %s" % ", ".join(differ[:6]))
        self.play(unit, clang, "ir run", [lowered.get(obj, obj) for obj in objects], os.path.join(place, "suite.exe"))

    def table(self, unit, counts):
        """Write functions.tsv, and say how many functions have another count of instructions in another toolchain."""
        columns = sorted({column for row in counts.values() for column in row})
        with open(os.path.join(self.folder, unit.name, "functions.tsv"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("source\tfunction\t%s\n" % "\t".join(columns))
            for (source, function), row in sorted(counts.items()):
                fh.write("%s\t%s\t%s\n" % (source, function, "\t".join(str(row.get(one, "")) for one in columns)))
        plain = [one for one in columns if ":" not in one]
        other = sum(len({row.get(one) for one in plain}) > 1 for row in counts.values())
        print("  %d functions, %d with another count of instructions in another toolchain" % (len(counts), other))

    def unit(self, unit, chains):
        """Each part for one unit."""
        print("== %s (%s)" % (unit.name, unit.suite))
        counts = {}
        cases = {}
        for chain in chains:
            folder = os.path.join(self.folder, unit.name, chain.name)
            objects = self.objects_of(unit, chain, folder)
            if objects is None:
                continue
            cases[chain.name] = self.play(unit, chain, "behavior", objects, os.path.join(folder, "suite.exe"))
            self.listings(unit, chain, folder, counts)
            if chain.name == "clang":
                self.through_ir(unit, chain, folder, objects)
        known = {name: found for name, found in cases.items() if found is not None}
        for case in sorted({case for found in known.values() for case in found}):
            results = {name: found.get(case, "absent") for name, found in known.items()}
            if len(set(results.values())) > 1:
                said = ", ".join("%s %s" % pair for pair in sorted(results.items()))
                self.failures.append("%s: the toolchains do not agree on %s: %s" % (unit.name, case, said))
        self.table(unit, counts)


def verify(root, folder, units, chains, objdump, jobs, use_ghidra):
    """Verify each unit with each toolchain that is present. Gives 0, or 1 where one part of it fails."""
    here = [chain for chain in chains if chain.present()]
    absent = [chain.name for chain in chains if not chain.present()]
    if not here:
        print("verify: no toolchain is present")
        return 1
    os.makedirs(folder, exist_ok=True)
    print(
        "verify: toolchains %s%s"
        % (", ".join(one.name for one in here), "; absent: " + ", ".join(absent) if absent else "")
    )
    run = Run(root, folder, objdump, jobs, use_ghidra)
    for unit in units:
        run.unit(unit, here)
    print("verify: %d suites, the run is in %s" % (len(units), folder))
    for failure in run.failures:
        print("  " + failure)
    print("verify: %d failures" % len(run.failures))
    return 1 if run.failures else 0
