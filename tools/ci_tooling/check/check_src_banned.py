#!/usr/bin/env python3
r"""Fail if a ``src/`` C/C++ file uses a construct banned by ``docs/SRCBANNED.md``.

This is the mechanical guardrail behind that checklist. The pre-commit hook runs it on the staged
``src/`` sources. It refuses the commit if a banned construct appears. Thus a violation can never
land. It scans for the hard bans that a machine can detect:

- unbounded ``strlen``;
- each standard header, in the whole repository and not only in src/ (ban #25). The one exception is a suite in
  ORACLES, which compares the library with a function of the standard library;
- the heap / parse functions of the standard library;
- the ``auto`` keyword;
- blocking ``delay()``;
- the non-reentrant ``gmtime`` / ``localtime`` / ``ctime`` / ``asctime`` family;
- em-dashes;
- runtime dispatch that the binary does not resolve (ban #22: ``virtual``, class hierarchies, RTTI,
  ``std::function``);
- mid-file ``#include`` (ban #17);
- ``size_t``, ``ssize_t``, ``ptrdiff_t`` and ``std::``, in the whole tree (ban #26).
  The baseline has the count of each file, and a higher count fails.

Ban #17 refuses each ``#include`` after code, because every include must be at the top of the file.
The only exemption is a justified ``// PROTOCORE_ALLOW_LATE_INCLUDE:`` on an ordered include that
derives from earlier macros.

This scan does *not* enforce ban #5 (bare ``millis()``). It is a rule for new timing code. A
whole-file scan cannot tell a new call from an old timing site. Also, the clock source
(``src/server/clock/clock.h``) must call the platform ``millis()`` to supply ``protocore_millis()``.
It stays a review item (``rg -n '\bmillis\s*\(' src/``), and not a mechanical gate.

The scan first blanks comments and string / char literals, and keeps the line numbers. Thus a
construct *named* in a comment ("without <string.h> / strlen") is not a violation. Only real code
is.

Usage:

```
python -m tools.ci_tooling.check.check_src_banned <file>...   # scan the given files (pre-commit: the staged set)
python -m tools.ci_tooling.check.check_src_banned --all        # scan every C/C++ file under src/
```

The exit status is 1 if the scan finds a violation (with a file:line report on stderr), else 0. The
scan reads only paths under ``src/``. ``examples/`` and ``test/`` are exempt per docs/SRCBANNED.md.
"""

import json
import pathlib
import re
import subprocess
import sys

from tools.ci_tooling import ports
from tools.ci_tooling.lib import baseline as bl
from tools.ci_tooling.lib import doc_region as dr
from tools.ci_tooling.lib import src_symbols

# Anchored to the repo, and not to cwd. From another directory, a relative Path("src") resolves to nothing, and a scan
# of nothing exits 0.
_ROOT = dr.repo_root(__file__)
SRC = pathlib.Path(_ROOT) / "src"
EXTS = {".c", ".cc", ".cpp", ".h", ".hpp", ".ino"}

# Ban #22: runtime dispatch that the binary does not resolve. A virtual call reads a vtable pointer out of the object,
# and jumps through it. Thus the target is unknown until the object exists. The image does not show the worst-case path,
# and the compiler cannot inline or devirtualize the call. A corrupted object turns every later call into an arbitrary
# jump.
#
# That is the same nondeterminism that this library refuses in all other places: fixed pools, compile-time sizes, a
# bounded worst case. RTTI adds a cost with no bound, and std::function erases the type through an allocation. Dispatch
# here is a function pointer in an owned context (ProtoHandler), or a spec/table walk (protocore_field). The linker can
# see both as a whole.
_VIRTUAL_MSG = (
    "virtual dispatch; the call target is not known from the binary, so the worst case is not "
    "either. Use a function pointer in an owned context, or a spec/table walk"
)
_INHERIT_MSG = "class hierarchy; compose an owned context instead of inheriting (see ban #22)"
_RTTI_MSG = "RTTI (dynamic_cast/typeid); the type is known at the call site - state it (see ban #22)"
_STDFUNCTION_MSG = "std::function type-erases through an allocation; use a plain function pointer (see ban #22)"

# (compiled pattern, ban number, message). Patterns run on code with no comments or strings. Each replacement (pcdelay,
# protocore_millis, strnlen, gmtime_r) passes, because there the banned token is not on a word boundary. For example,
# "protocore_millis" has no boundary before "millis".
BANS = [
    (re.compile(r"\bstrlen\s*\("), 1, "strlen (unbounded read); use strnlen(p, cap)"),
    # Not after `.` or `->`, because a pimpl module publishes members by plain verb. Thus `Ws.free(...)` and
    # `Sse.free(...)` release an entry back to the own table of that module, and never get to the allocator. A match on
    # the bare token reads each of them as a heap call.
    (
        re.compile(r"(?<![.>\w])(?:malloc|calloc|realloc|free|aligned_alloc)\s*\("),
        2,
        "heap allocation; use fixed BSS buffers",
    ),
    (
        re.compile(r"\b(?:atoi|atol|atoll|strtol|strtoll|strtoul|strtoull|strtod|strtof|qsort|srand|rand)\s*\("),
        2,
        "stdlib parse/util function; hand-roll it",
    ),
    (
        re.compile(r"\b(?:memcpy|memmove|memcmp|memchr|memset)\s*\("),
        24,
        "libc byte op; use memor.cpy / .move_down / .move_up / .cmp / .chr / .set (memoria_operor.h), "
        "or proxim.read / .load16|32|64 (proximus_operor.h) for a raw unaligned move",
    ),
    (re.compile(r"\bauto\b"), 3, "auto keyword; spell the explicit type"),
    (re.compile(r"\bdelay\s*\("), 4, "delay(); use pcdelay(ms) from server/clock/clock.h"),
    # Not after `.` or `->`, as with the heap ban. TimeCompat publishes the reentrant call as a member with the name
    # `gmtime`. Thus `TimeCompat.gmtime(TimeCompat.internal)` fills a `struct tm` from the caller, and is the _r form.
    # The only owner (shared/time_compat/time_compat.c) calls gmtime_r / gmtime_s, and this ban guards it.
    (re.compile(r"(?<![.>\w])(?:gmtime|localtime|ctime|asctime)\s*\("), 8, "non-reentrant time; use the _r form"),
    (re.compile("—"), 7, "em-dash; use a comma / parentheses / a linking word"),
    (re.compile(r"\bvirtual\b"), 22, _VIRTUAL_MSG),
    (re.compile(r"\b(?:class|struct)\s+\w+\s*:\s*(?:public|protected|private|virtual)\b"), 22, _INHERIT_MSG),
    (re.compile(r"\b(?:dynamic_cast|typeid)\b"), 22, _RTTI_MSG),
    (re.compile(r"\bstd::function\b"), 22, _STDFUNCTION_MSG),
    # scan_file applies ban 18, and this list does not, because the ban fires only at file/namespace scope. A `static
    # constexpr` MEMBER of a struct is a scoped data table. Other code does not use it as a size.
]

_INCLUDE = re.compile(r"^\s*#\s*include\b")
_PREPROC = re.compile(r"^\s*#")
# Ban #17: mid-file #include. All includes must be at the top of a src/ file. An #include after real code makes the
# dependency graph depend on the read order. It also hides the layers (see the ecdsa.cpp / chacha20.cpp hoist). Real
# code is each non-blank line that is not a preprocessor directive. Comments and strings are already blank.
#
# Preprocessor lines (#if/#define/#pragma/...) and blank lines do NOT open the code region. Thus a top-of-file `#if
# ... #include ... #endif` block is acceptable. An ordered include that must run after earlier macros resolve, and
# cannot move to the top, needs a marker. That marker is a justified `// PROTOCORE_ALLOW_LATE_INCLUDE: <reason>` on
# the include line.
#
# The two linkage markers also do not open the code region. In C they expand to nothing, and in C++ to `extern "C" {`
# and `}`. Thus an include after one does not depend on the read order, and does not hide a layer. The file protocore.h
# opens the block above its include list, to give C linkage to every header below it in one place.
_MIDINC_MSG = "#include after the first function; hoist it above them"
# A FUNCTION DEFINITION opens the region that an include must not follow. All lines above the first one are still the
# include region: preprocessor directives and the blocks that they guard, typedefs, aggregates, forward declarations and
# prototypes. Thus a guarded `#if ... #include ... #endif`, and a forward declaration that a later include needs, both
# pass. A signature ends in `)`, with an optional `{` after it (Allman puts the brace on the next line). `=` means an
# initializer, and `;` means a prototype. Neither defines a function.
_FUNC_HEAD = re.compile(r"\s*(?!#)(?!typedef\b)(?!return\b)[A-Za-z_][\w\s*&,<>:\[\]]*\(")


def _func_sig(line):
    """True when line reads as the signature of a function definition.

    The head runs to the first `(`. The rest holds no `;` and no `=`, and its last `)` has nothing after it but
    `const`, `{` and space.
    """
    head = _FUNC_HEAD.match(line)
    if not head:
        return False
    rest = line[head.end() :]
    close = rest.rfind(")")
    if close < 0 or ";" in rest or "=" in rest:
        return False
    return rest[close + 1 :].strip().removesuffix("{").rstrip() in ("", "const")


_ALLOW_LATE = "PROTOCORE_ALLOW_LATE_INCLUDE"

# Ban #18: constexpr. The preprocessor cannot see a constexpr value. Thus it cannot appear in an #if, cannot set
# the #define default of another knob, and cannot fail at config time. Thus a constexpr can make a feature such as
# PROTOCORE_ENABLE_EDGE_MESH fail to compile. It is exempt only where the implemented standard requires constexpr,
# with a justified `// PROTOCORE_ALLOW_CONSTEXPR: <reason>` on the line.
_ALLOW_CONSTEXPR = "PROTOCORE_ALLOW_CONSTEXPR"
# Only a SCALAR free constant is a value that other code uses as a size. Two shapes at file scope
# are not. A flag on them asks for a #define that cannot exist:
#
# - A struct/class-typed constant. `constexpr protocore_crc_params PROTOCORE_CRC8_SMBUS = {...}` is
#   a data table, and not a size. An aggregate initializer is not a macro.
# - An out-of-line definition of a static member. C++ before C++17 requires
#   `constexpr FocasCmd FocasCommand::x;`, and it defines a member that a class already declares.
_CONSTEXPR = re.compile(
    r"\bconstexpr\b\s+(?:u?int(?:8|16|32|64)_t|size_t|int|long|short|char|unsigned(?:\s+\w+)?|bool|float|double)"
    r"\s+\w+\s*[=;]"
)
# Must NOT require the brace on the same line, because this codebase uses Allman braces. Thus `struct LoraReg` and its
# `{` are on separate lines. A `;` at the end means a forward declaration, which opens no body.
_AGGREGATE = re.compile(r"\b(?:struct|class|union)\b[^;{]*$|\b(?:struct|class|union)\b[^;{]*\{")
_CONSTEXPR_MSG = (
    "constexpr at file/namespace scope; #define it in protocore_config.h so the "
    "preprocessor can see it (justify a standard-dictated one with "
    "// PROTOCORE_ALLOW_CONSTEXPR: <reason>)"
)


# Ban #19: a function-local array. Stack memory is the only allocation that this library does not count. Every other
# byte is a fixed BSS pool, sized at config time. Thus peak RAM is a number that you can compute before you flash the
# part. A local array is not in that count, and the worst-case stack depth becomes the allocation of the deepest call
# chain.
#
# The work buffers already exist, and are reentrant by construction. Thus they cost nothing to use.
# protocore_plaintext_alloc()/PlaintextScope borrows from the OWN per-worker arena of the caller. That arena has one
# partition for each worker, plus the ghost (PROTOCORE_REG_POOL_SLOTS). Crypto leaf math takes fixed offsets in
# crypto_work through the region map.
#
# Exempt: `static` locals only, because they are already BSS. Ban 16 and check_owned_context.py own those. No comment
# waives this ban.

# Ban #20: snprintf and vsnprintf. On each call, the code parses a format string at RUNTIME, to find again what the code
# knew at compile time. That costs about 3x a direct append of the pieces, and it also pulls in the libc float
# formatter. Build the frame. protocore_sb (src/mmgr/membuild.h) bump-appends into a buffer that the caller owns. It
# latches ok=false the first time that a piece does not fit. Thus an overflow is one flag test at the end, and not a
# truncation that nobody sees.
#
# It also carries its own capacity. Thus the sweep of this ban comes BEFORE #19, because it makes the size of each
# buffer explicit at the protocore_sb init. Thus a change of the array into a borrowed pointer can no longer change a
# sizeof() into 4 with no error.
_SNPRINTF = re.compile(r"\bv?snprintf\s*\(")
_ALLOW_SNPRINTF = "PROTOCORE_ALLOW_SNPRINTF"
_SNPRINTF_MSG = (
    "snprintf/format-string formatting; build the frame with protocore_sb (shared/"
    "strbuf.h) - protocore_sb_put/protocore_sb_u32/protocore_sb_json then protocore_sb_finish (justify a true "
    "exception with // PROTOCORE_ALLOW_SNPRINTF: <reason>)"
)
# Anchored at the start of a statement, and needs `;`, `=` or `{` after the subscripts. Thus a USE (`buf[i] = x;`,
# `return t[n];`) can never match, because only a declaration has a type token before the name. Multi-dimensional
# subscripts are one match, and not two.
#
# The separator between type and name must be REAL: whitespace, or a pointer star. With an optional separator, the
# engine backtracks and splits a single identifier. It then matches `out[i] = x;` as type `o` + name `ut`. With no
# `\s+`, the pattern reports 1990 assignments as declarations.
_STACK_ARRAY = re.compile(
    r"^\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|union\s+)*"
    r"(?!return\b|else\b|case\b|delete\b|new\b)"
    r"[A-Za-z_]\w*(?:\s*::\s*\w+)*(?:\s*<[^;>]*>)?(?:\s+|\s*\*+\s*)"
    r"(\w+)\s*(?:\[[^\]]*\])+\s*[;={]"
)
_STACK_ARRAY_MSG = (
    "function-local array; stack is outside the deterministic footprint. Borrow it: "
    "protocore_plain_guard()->temporary_buf_alloc() for handler/IO buffers (fail closed on null), or a "
    "crypto_work region for crypto leaf math"
)


def scan_file(path):
    """Return a list of (path, line_no, ban_no, message) violations in one file."""
    try:
        code = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    clean = src_symbols.blank_comments_and_strings(code)
    raw_lines = code.splitlines()
    hits = []
    seen_code = False
    pp_cont = False  # previous line was a preprocessor directive continued with a trailing backslash
    brace = 0  # nesting depth, for ban 18's file/namespace-scope test
    agg_at = []  # depths at which a struct/class/union body opened
    agg_pending = False  # saw a struct/class/union head, waiting for its brace (Allman style)
    ns_depth = 0  # open namespace blocks; brace beyond this means a function body
    ns_pending = False  # saw a namespace head, waiting for its brace
    func_pending = False  # saw a function signature, waiting for its brace (Allman style)
    for line_no, line in enumerate(clean.splitlines(), 1):
        # Ban 18: only a FREE constexpr (file or namespace scope) is a value that other code uses as a size. The ban
        # excludes two.
        #
        # The first is a member of a struct used as a namespace (a scoped data table). The second is a FUNCTION-LOCAL
        # constant. Only one function can see it. Thus it can never feed preprocessor arithmetic. A #define of it leaks
        # it out of the function, into the rest of the translation unit.
        in_block = brace > ns_depth
        if _CONSTEXPR.search(line) and not agg_at and not in_block and _ALLOW_CONSTEXPR not in raw_lines[line_no - 1]:
            hits.append((str(path), line_no, 18, _CONSTEXPR_MSG))
        # Ban 19: the mirror image. Only a FUNCTION-LOCAL array is stack. A member of a struct/class/union is the
        # owned-context storage that this codebase already requires. The resp[2048] of opcua and the cap_buf[2048] of
        # udp are fields, and not stack. A file-scope array is BSS. `static` locals are also BSS, and belong to ban 16.
        if in_block and not agg_at and _STACK_ARRAY.match(line) and not re.search(r"\bstatic\b", line):
            hits.append((str(path), line_no, 19, _STACK_ARRAY_MSG))
        if _SNPRINTF.search(line) and _ALLOW_SNPRINTF not in raw_lines[line_no - 1]:
            hits.append((str(path), line_no, 20, _SNPRINTF_MSG))
        # Allman braces: `struct LoraReg` and its `{` are on separate lines. Thus the scan keeps the aggregate as
        # pending, and it claims the next brace that opens.
        if re.match(r"\s*namespace\b", line):
            ns_pending = True
        if _AGGREGATE.search(line):
            agg_pending = True
        if "{" in line and agg_pending:
            agg_at.append(brace + 1)
            agg_pending = False
        elif "{" in line and ns_pending:
            ns_depth += 1
            ns_pending = False
        prev_brace = brace  # depth this line opened at, before its own braces are counted
        brace += line.count("{") - line.count("}")
        agg_at = [d for d in agg_at if d <= brace]
        ns_depth = min(ns_depth, brace)
        for pattern, ban_no, message in BANS:
            if pattern.search(line):
                hits.append((str(path), line_no, ban_no, message))
        stripped = line.strip()
        is_pp = pp_cont or bool(_PREPROC.match(line))  # a `\`-continued #if spans lines - all are preprocessor
        if _INCLUDE.match(line) and not pp_cont:
            if seen_code and _ALLOW_LATE not in raw_lines[line_no - 1]:
                hits.append((str(path), line_no, 17, _MIDINC_MSG))
        # The first function definition closes the include region. A signature at file scope arms it. The brace after it
        # opens the body, on the same line or the next, because the tree is Allman. An aggregate or namespace claims its
        # own brace above. Thus the last case is a function.
        if not seen_code and not is_pp and not agg_pending and not ns_pending and prev_brace == 0:
            if func_pending and "{" in line:
                seen_code = True
            func_pending = _func_sig(line)
            if func_pending and "{" in line:
                seen_code = True
        pp_cont = is_pp and stripped.endswith("\\")
    return hits


# Ban #25: the types come from embed_types.h, and the text and memory calls come from MMgr. The clock and the files of
# a host program come from ports/host/host_os.h. A suite of ORACLES needs the function of the standard library. Its
# cases compare the result of the library with the result of that function.
_STD_HEADER = re.compile(
    r"^\s*#\s*include\s*<(?:(?:assert|complex|ctype|errno|fenv|float|inttypes|iso646|limits|locale|math|setjmp|signal|"
    r"stdalign|stdarg|stdatomic|stdbool|stddef|stdint|stdio|stdlib|stdnoreturn|string|tgmath|threads|time|uchar|wchar|"
    r"wctype)\.h|[a-z_]+)>"
)
_STD_MSG = "standard header; use embed_types.h, MMgr or ports/host/host_os.h. Only a test oracle can have one"
ORACLES = {
    "test/unit/src/crypto/test_entropy_source/test_entropy_source.c",
    "test/unit/src/ports/esp/esp_stdlib/test_esp_stdlib/test_esp_stdlib.c",
    "test/unit/src/shared/console/test_console/test_console.c",
}


def scan_std_headers(argv):
    """Return the standard headers of the tracked C and C++ files, or of the files in @p argv."""
    if "--all" in argv:
        listed = subprocess.run(["git", "-C", _ROOT, "ls-files"], capture_output=True, text=True, check=True)
        names = listed.stdout.splitlines()
    else:
        names = [_norm(f) for f in argv]
    hits = []
    for name in names:
        path = pathlib.Path(_ROOT) / name
        if path.suffix not in EXTS or name in ORACLES or not path.is_file():
            continue
        code = path.read_text(encoding="utf-8", errors="replace")
        for line_no, line in enumerate(code.splitlines(), 1):
            if _STD_HEADER.match(line):
                hits.append((name, line_no, 25, _STD_MSG))
    return hits


# Ban #26: embed_word is the type of each offset and each length. The type size_t is as wide as a pointer. Thus one
# source gives different code on a 64-bit host and on a 32-bit board.
_SIZE_TYPE = re.compile(
    r"\b(?:size_t|ssize_t|ptrdiff_t|u?int(?:8|16|32|64|ptr|max)_t|NULL|offsetof|U?INT(?:8|16|32|64)_(?:MAX|MIN|C)|SIZE_MAX|sizeof|alignof|_Alignof)\b"
    r"|\bstd::"
)
_SIZE_MSG = "a banned name; use embed_word for a length, EMBED_SIZEOF, and the names of embedded_types"
SIZE_COUNTS = pathlib.Path(__file__).with_name("size_baseline.json")
# The files of these directories come from a generator or from a dependency.
_NOT_OURS = ("src/src/", "src/ports/arduino/", "deps/")


def size_lines(argv):
    """Return {file: [line numbers]} of the C and C++ files that have a name of ban #26."""
    if "--all" in argv or "--baseline" in argv:
        listed = subprocess.run(["git", "-C", _ROOT, "ls-files"], capture_output=True, text=True, check=True)
        names = listed.stdout.splitlines()
    else:
        names = [_norm(f) for f in argv]
    found = {}
    for name in names:
        path = pathlib.Path(_ROOT) / name
        if path.suffix not in EXTS or name in ORACLES or name.startswith(_NOT_OURS) or not path.is_file():
            continue
        clean = src_symbols.blank_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        lines = [at for at, line in enumerate(clean.splitlines(), 1) if _SIZE_TYPE.search(line)]
        if lines:
            found[name] = lines
    return found


def size_counts():
    """Return {file: count} of the recorded lines."""
    return json.loads(SIZE_COUNTS.read_text(encoding="utf-8")) if SIZE_COUNTS.exists() else {}


def scan_sizes(argv):
    """Return a violation for each file with more lines of ban #26 than the recorded count."""
    counts = size_counts()
    return [
        (name, lines[-1], 26, f"{_SIZE_MSG} ({len(lines)} lines, {counts.get(name, 0)} recorded)")
        for name, lines in size_lines(argv).items()
        if len(lines) > counts.get(name, 0)
    ]


def _norm(path):
    """Repo-relative, with forward slashes: the shape of the keys in the committed baseline.

    The scan has its anchor at the repo, and thus cwd cannot make it a no-op. That makes the scanned paths absolute. The
    key must go back to repo-relative, or every recorded site reads as new. It also must not carry the separator of the
    host.
    """
    s = str(path).replace("\\", "/")
    root = _ROOT.replace("\\", "/").rstrip("/") + "/"
    if s.startswith(root):
        return s[len(root) :]
    return s


def collect(argv):
    if "--all" in argv:
        return [p for p in SRC.rglob("*") if p.suffix in EXTS and not ports.is_port(str(p.relative_to(SRC.parent)))]
    return [
        f
        for f in argv
        if pathlib.Path(f).suffix in EXTS and _norm(f).startswith("src/") and not ports.is_port(_norm(f))
    ]


# Ban 19 has a baseline: a recorded site passes, and a new site fails. Every other ban
# fails on sight. A number leaves this set when its count is zero.
BASELINED = {19}
BASELINE = bl.path_for(__file__, "sweep_baseline")


_CONSTEXPR_KEYWORD = re.compile(r"\bconstexpr\b")
_CONSTEXPR_RUN = re.compile(r"[\w:<>*&\s]*")


def _constexpr_name(line):
    """The name that a constexpr on line declares, or None.

    The name is the word just before the first `=`, `(`, `{` or `[` after the keyword, with only space between. Each
    character from the keyword to that mark is a word character, `:`, `<`, `>`, `*`, `&` or space.
    """
    for kw in _CONSTEXPR_KEYWORD.finditer(line):
        end = _CONSTEXPR_RUN.match(line, kw.end()).end()
        if end == len(line) or line[end] not in "=({[":
            continue
        head = line[kw.end() : end].rstrip()
        start = len(head)
        while start > 0 and (head[start - 1].isalnum() or head[start - 1] == "_"):
            start -= 1
        if start < len(head):
            return head[start:]
    return None


def _key(v):
    """Identify a violation by file + DECLARED NAME, not by line and not by message.

    Not the line number, because a site must not come back when lines above it move. Also not the message, because it is
    the same for every constexpr. A key on the message gives one key to each file. A new constexpr in a file that
    already has one then passes. The declared name is stable across edits above it, and unique in a file.
    """
    raw_path, line_no, ban_no, message = v
    # The baseline is a committed file that every platform reads. Thus the key must not carry the path separator of the
    # host. On Windows, rglob() gives WindowsPath. With that separator, every recorded site reads as new there. The gate
    # then reports the whole ratcheted set as a regression on Windows, while CI on Linux passes.
    path = _norm(raw_path)
    if ban_no in (18, 19):
        # falls through to the name-based key; ban 19 wraps this with an occurrence ordinal
        try:
            raw = pathlib.Path(raw_path).read_text(encoding="utf-8", errors="replace").splitlines()
            src_line = raw[line_no - 1]
            if ban_no == 18:
                name = _constexpr_name(src_line)
            else:
                m = _STACK_ARRAY.match(src_line)
                name = m.group(1) if m else None
            if name:
                return f"{path}|{ban_no}|{name}"
        except (OSError, IndexError):
            pass
        # no parseable name (a continuation line): fall back to the line's own text
        return f"{path}|{ban_no}|line{line_no}"
    if ban_no == 20:
        # every snprintf shares one message. Thus the ordinal wrapper tells them apart
        return f"{path}|20|snprintf"
    return f"{path}|{ban_no}|{message}"


def _ordinal_keys(violations):
    """Map each ban-19 violation to a key that is unique PER SITE.

    A bare `path|19|name` key is not unique: ecdsa.cpp declares `t[8]` in three different functions. Thus one key covers
    all three, and a fourth that comes back passes with no report. A number for each occurrence keeps the recorded set
    prefix-closed under removal. A removed site leaves the ordinals of the others inside the baseline, but an ADDED one
    makes an ordinal that nobody recorded. Thus the count can decrease, and never increase. That is the full contract.

    The violation tuple carries its line number. Thus it is unique, and safe as an index.
    """
    seen, out = {}, {}
    for v in violations:
        base = _key(v)
        seen[base] = seen.get(base, 0) + 1
        out[v] = f"{base}#{seen[base]}"
    return out


def main(argv):
    violations = []
    for path in collect(argv):
        violations.extend(scan_file(path))
    violations.extend(scan_std_headers(argv))
    violations.extend(scan_sizes(argv))

    # A ban in BASELINED fails only on a site that the baseline does not record. Every other ban fails on sight.
    ratcheted = [v for v in violations if v[2] in BASELINED]
    others = [v for v in violations if v[2] not in BASELINED]
    ordinals = _ordinal_keys(ratcheted)

    if "--baseline" in argv:
        n = bl.save(BASELINE, (ordinals[v] for v in ratcheted))
        print(f"check_src_banned: recorded {n} known site(s) as the floor (bans {sorted(BASELINED)})")
        sizes = {name: len(lines) for name, lines in sorted(size_lines(argv).items())}
        SIZE_COUNTS.write_text(json.dumps(sizes, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"check_src_banned: recorded {sum(sizes.values())} line(s) in {len(sizes)} file(s) (ban 26)")
        return 0

    new_ratcheted, known, fixed = bl.filter_new(ratcheted, lambda v: ordinals[v], BASELINE)
    violations = others + new_ratcheted

    if violations:
        print("check_src_banned: banned constructs (see docs/SRCBANNED.md):", file=sys.stderr)
        for path, line_no, ban_no, message in violations:
            print(f"  {path}:{line_no}: [ban #{ban_no}] {message}", file=sys.stderr)
        print(f"check_src_banned: {len(violations)} violation(s) - fix them.", file=sys.stderr)
        return 1
    if known:
        print(
            f"check_src_banned: OK - no new violations "
            f"({known} known ratcheted site(s) remain{f', {fixed} fixed' if fixed else ''})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
