"""One module converter: flat C module -> the sha256 golden shape.

Two phases so the inference is reviewable before it writes anything:

```
  goldenize.py scan <module.h>          print the spec it infers, as JSON
  goldenize.py gen  <spec.json>         write the header, restructure the .c, rewrite call sites
  goldenize.py gen  <spec.json> --dry   print the diff it would apply, and write nothing
```

--dry works on each subcommand that writes (gen, shape, pimpl, funnel). Thus a person reads the output before it lands,
and not after.

The spec is small, and a person can edit it. Thus, when the scanner reads a module wrong, an edit to one JSON file
corrects it, and no other script is necessary. The rewrite of call sites goes through nsconv. nsconv knows literals,
hoists to the statement (not the line), and refuses loop conditions.
"""

import difflib, io, json, os, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nsconv as N
from codemask import code_mask
from funnel import find_context, funnel

BRIEF_FORMAT = " * @brief %s"
CALL_SITES_LABEL = "call sites:"
CONFIG_INCLUDE_LINE = '#include "protocore_config.h" // the entry point: protocore_types.h for the widths\n'
DESIGNATED_INIT_FORMAT = "    .%s = %s,"
HEADER_LABEL = "header:"
IFNDEF = "#ifndef"
IFNDEF_PATTERN = "#ifndef (\\w+)"
INCLUDE_DIRECTIVE = "#include"
INCLUDE_LINE_FORMAT = "#include %s\n"
NOTE_MARK = "   NOTE"
NOTE_PREFIX = "   NOTE "
NS_TYPEDEF_END_PATTERN = "\\}\\s*(\\w+Ns)\\s*;"
OPEN_BRACE_PATTERN = "\\s*\\{"
PROTOCORE_BORROW_FORMAT = "PROTOCORE_%s_BORROW"
PUBLIC_NAME_FORMAT = "protocore_%s_%s"
SKIPPED_FORMAT = "   SKIPPED %s:%d  %s"
SOURCE_LABEL = "source:"
SPAN_CALL_FORMAT = "protocore_%s_span()"
STATIC_ENTRY_PATTERN = "^static void %s_\\w+\\(uint8_t \\*(?:restrict )?work\\)"
STRUCT_KEYWORD = "struct "
TABLE_INITIALIZER_PATTERN = "\\b%s\\s+%s\\b[^=;]*=\\s*\\{(.*?)\\};"
TABLE_MEMBER_FORMAT = "    void (*const %s)(uint8_t *work);"
TYPEDEF_END_FORMAT = "} %s;"
TYPEDEF_STRUCT = "typedef struct"
WHOLE_WORD_PATTERN = "(?<![\\w])%s(?![\\w])"
WORK_NAME_FORMAT = "%s_work"

DECLS_OPEN = "EMBED_BEGIN_DECLS\n\n"

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# --dry: every write goes through emit(), which prints the diff and leaves the file alone. The
# reads that follow still see the originals. Thus a dry run is the whole conversion, shown.
DRY = False
FORCE = False


def emit(path, text):
    """Write @p text to @p path, or under --dry print the unified diff it would apply.

    C goes through clang-format on the way out. Thus the diff shown is the diff that lands and a
    generated line is laid out the same as a hand-written one.
    """
    if path.endswith((".c", ".h")):
        text = formatted(path, text)
    old = io.open(path, encoding="utf-8").read() if os.path.exists(path) else ""
    if not DRY:
        io.open(path, "w", encoding="utf-8", newline="").write(text)
        return
    rel = os.path.relpath(path, R).replace("\\", "/")
    lines = list(difflib.unified_diff(old.splitlines(True), text.splitlines(True), "a/" + rel, "b/" + rel))
    if not lines:
        print("   unchanged: " + rel)
        return
    for line in lines:
        sys.stdout.write(line if line.endswith("\n") else line + "\n")


CLANG_FORMAT = os.environ.get("CLANG_FORMAT", "clang-format")


def formatted(path, text):
    """The text as .clang-format lays it out. Unformatted text on a format failure, reported.

    The pipe is UTF-8 in both directions, and the code states it. The platform default on Windows is cp1252. A source
    file with a character outside cp1252, such as an arrow in a comment, then raises UnicodeEncodeError in the middle of
    a run. At that time the header and the source are already written."""
    try:
        r = subprocess.run(
            [CLANG_FORMAT, "--assume-filename=" + path],
            input=text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            cwd=R,
        )
    except OSError as ex:
        print("   NOTE clang-format did not run (%s); output is unformatted" % ex)
        return text
    if r.returncode != 0:
        print("   NOTE clang-format refused %s: %s" % (os.path.basename(path), r.stderr.strip()))
        return text
    return r.stdout


DECL_LINE = re.compile(r"^(?=[A-Za-z_])", re.M)
DECL_HEAD = re.compile(r"[A-Za-z_][\w\s*]*\(")
DECL_PARAMS = re.compile(r"[^;{]*")
DECL_RET = re.compile(r"[A-Za-z_][\w\s]*")


class Decl:
    """One prototype that iter_decls found: its text, its start, and its ret, name and params."""

    def __init__(self, text, start, parts):
        self._text, self._start, self._parts = text, start, parts

    def group(self, key=0):
        return self._text if key == 0 else self._parts[key]

    def start(self):
        return self._start


def word_before(text):
    """Where the word at the end of text starts, or len(text) when text does not end in a word character."""
    n = len(text)
    while n > 0 and (text[n - 1].isalnum() or text[n - 1] == "_"):
        n -= 1
    return n


def iter_decls(s):
    """Each prototype at the start of a line of s: `ret name(params);`.

    The ret opens on a letter or `_`, holds words and space, and ends in space or `*`. The name opens on a letter or
    `_`. The params run to the last `)` before the first `;`, and hold no `{`.
    """
    at = 0
    for line in DECL_LINE.finditer(s):
        start = line.start()
        head = DECL_HEAD.match(s, start) if start >= at else None
        region = DECL_PARAMS.match(s, head.end()) if head else None
        params = region.group(0).rstrip() if region else ""
        if not region or region.end() == len(s) or s[region.end()] != ";" or not params.endswith(")"):
            continue
        before = s[start : head.end() - 1].rstrip()
        cut = word_before(before)
        ret, name = before[:cut], before[cut:]
        core = ret.rstrip(" \t\r\n\f\v*")
        if not name or name[0].isdigit() or core == ret or not DECL_RET.fullmatch(core):
            continue
        at = region.end() + 1
        yield Decl(s[start:at], start, {"ret": ret, "name": name, "params": params[:-1]})


# A width, as a member name, for two entries that want the same name at different types. The key is the return type.
# Thus the name tells what the member holds.
WIDTH_MEMBER = {
    "uint8_t": "u8",
    "uint16_t": "u16",
    "uint32_t": "u32",
    "uint64_t": "u64",
    "int8_t": "i8",
    "int16_t": "i16",
    "int32_t": "i32",
    "int64_t": "i64",
    "size_t": "n",
    "float": "f32",
    "double": "f64",
}


def resolve_result_collisions(entries, notes):
    """One member name per type. Two entries that landed on the same name at DIFFERENT types would
    share one declaration. Thus the wider one is silently truncated to the narrower - a get_word
    reporting 0x1234 as 0x34. The second and later types get a width-derived name instead.
    """
    seen = {}  # member -> the type that claimed it
    for e in entries:
        r = e.get("result")
        if not r:
            continue
        rtype = e["result_type"]
        if seen.setdefault(r, rtype) == rtype:
            continue
        alt = WIDTH_MEMBER.get(rtype)
        # stderr, because scan's stdout is the spec JSON and a caller pipes it.
        if not alt or seen.get(alt, rtype) != rtype:
            notes.append("%s returns %s and cannot share the '%s' member; name it in the spec" % (e["entry"], rtype, r))
            print(NOTE_PREFIX + notes[-1], file=sys.stderr)
            continue
        notes.append(
            "%s returns %s, so it reports on '%s' rather than sharing '%s' with a %s"
            % (e["entry"], rtype, alt, r, seen[r])
        )
        print(NOTE_PREFIX + notes[-1], file=sys.stderr)
        e["result"] = alt
        seen[alt] = rtype
    flag_unit_results(entries, notes)
    return entries


# member names that state a unit and not a width. Thus they only read correctly on a module whose
# value carries that unit
UNIT_MEMBER = {"ms": "milliseconds"}


def flag_unit_results(entries, notes):
    """Report a default result member that names a unit. RESULT maps uint32_t to 'ms', which reads as
    milliseconds on every uint32_t an entry returns, CRCs and counts included.
    """
    for e in entries:
        unit = UNIT_MEMBER.get(e.get("result"))
        if unit:
            notes.append(
                "%s reports on '%s', which names %s; set it in the spec if it holds something else"
                % (e["entry"], e["result"], unit)
            )
            print(NOTE_PREFIX + notes[-1], file=sys.stderr)


# a return type -> the namespace member its value lands in
RESULT = {
    "void": None,
    "embed_bool": "ok",
    "int": "n",
    "size_t": "n",
    "uint32_t": "ms",
    "uint16_t": "value",
    "const char *": "text",
}


# widths and shapes that protocore_config.h already brings in. Each other type that a parameter names needs a forward
# declaration. If not, the golden header needs a sibling include to see it.
BUILTIN = {
    "void",
    "char",
    "int",
    "long",
    "short",
    "float",
    "double",
    "unsigned",
    "signed",
    "size_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "embed_bool",
    "protocore_span",
    "uintptr_t",
    "intptr_t",
    "ptrdiff_t",
}


def defining_header(name):
    """The header under src/ that defines @p name as a typedef, or "" if none does.

    A `struct X;` declaration names the same type only when X is a struct TAG. CanFrame is a typedef of an anonymous
    struct. Thus `struct CanFrame *` is a different, incomplete type. An args member with that declaration takes the
    wrong pointer. That is a warning under gcc, and an error where the benches build with -Werror.
    """
    pat = re.compile(r"\}\s*%s\s*;|typedef\s+[\w ]*\b%s\b\s*;" % (re.escape(name), re.escape(name)))
    for base, _dirs, files in os.walk(os.path.join(R, "src")):
        for f in files:
            if not f.endswith(".h"):
                continue
            p = os.path.join(base, f)
            if pat.search(io.open(p, encoding="utf-8", errors="ignore").read()):
                return os.path.relpath(p, os.path.join(R, "src")).replace("\\", "/")
    return ""


def ends_in_word(t):
    """(word, text before it) when t ends in `word ;`, with space allowed around each, or None."""
    body = t.rstrip()
    if not body.endswith(";"):
        return None
    head = body[:-1].rstrip()
    cut = word_before(head)
    return (head[cut:], head[:cut]) if cut < len(head) else None


def type_name(t, pointer_form):
    """The name that the type declaration t gives, or None.

    A name after the closing `}` comes first. Then, when pointer_form is true, the name in `(*name)`. Then the word
    before the last `;`.
    """
    tail = ends_in_word(t)
    if tail and tail[1].rstrip().endswith("}"):
        return tail[0]
    fp = re.search(r"\(\*(\w+)\)", t) if pointer_form else None
    if fp:
        return fp.group(1)
    return tail[0] if tail else None


def foreign_types(spec):
    """Base type names a parameter points at that neither the config nor this header supplies."""
    own = set()
    for t in spec.get("types", []):
        name = type_name(t, pointer_form=True)
        if name:
            own.add(name)
    out = []
    for e in spec["entries"]:
        for p in e["params"]:
            if "*" not in p["type"]:
                continue  # a by-value parameter needs the complete type, not a declaration
            t = p["type"].replace("const", " ").replace("*", " ").strip()
            t = re.sub(r"\s+", " ", t)
            if not t or t in BUILTIN or t in out or t in own or " " in t:
                continue
            out.append(t)
    return out


TYPEDEF = re.compile(
    r"(?:^/\*\*(?:(?!\*/).)*?\*/\s*)?^typedef\s+(?:struct|enum|union)?[^;{]*\{.*?\}\s*\w+\s*;"
    r"|(?:^/\*\*(?:(?!\*/).)*?\*/\s*)?^typedef\s+[^;{]+;",
    re.M | re.S,
)


def typedef_end(s, brace):
    """Index just past the `} name;` that closes the typedef whose body opens at s[brace]."""
    i, depth = brace, 0
    while i < len(s):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                j = s.find(";", i)
                return j + 1 if j != -1 else i + 1
        i += 1
    return len(s)


COND = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b([^\n]*)", re.M)


def entry_arms(spec):
    """The capability `#if` that holds the DEFINITION of each entry, by entry name.

    Some entries are on one arm only: begin/set_channel/end of promisc behind the vendor WiFi driver, and rx of modbus
    behind the net stack. Such an entry needs the same gate at its DECLARATION and at its INSTALL. If not, the
    initializer names a function that the arm did not compile. Read the gate from the original .c, before the
    conversion. Thus the gate is available when the generator writes the header.
    """
    p = os.path.join(R, spec["source"].replace("/", os.sep))
    if not os.path.exists(p):
        return {}
    s = io.open(p, encoding="utf-8", errors="replace").read()
    gate = spec.get("gate", "")
    stack, at = [], {}
    pos = 0
    for m in COND.finditer(s):
        kind, expr = m.group(1), m.group(2).strip()
        if kind in ("if", "ifdef", "ifndef"):
            stack.append(expr if kind == "if" else ("defined(%s)" % expr))
        elif kind == "elif" and stack:
            stack[-1] = expr
        elif kind == "else" and stack:
            stack[-1] = "!(%s)" % stack[-1]
        elif kind == "endif" and stack:
            stack.pop()
        at[m.end()] = list(stack)
        pos = m.end()
    marks = sorted(at)

    def stack_at(i):
        lo, hi, best = 0, len(marks) - 1, None
        while lo <= hi:
            mid = (lo + hi) // 2
            if marks[mid] <= i:
                best, lo = marks[mid], mid + 1
            else:
                hi = mid - 1
        return at.get(best, [])

    out = {}
    for e in spec["entries"]:
        defs = list(re.finditer(r"^[A-Za-z_][^\n;]*?\b%s\s*\([^;{]*\)\s*\{" % re.escape(e["flat"]), s, re.M))
        # Two definitions mean two arms, a capability arm and its complement, and the entry is in each build. The
        # generator gates only a SINGLE definition under a capability. A gate on a two-arm entry removes
        # begin/set_channel/end of promisc from the host build, which has stubs for that case.
        if len(defs) != 1:
            continue
        conds = [c for c in stack_at(defs[0].start()) if c and c != gate and "PROTOCORE" in c]
        if conds:
            out[e["entry"]] = conds[-1]
    _ = pos
    return out


def brace_end(s, brace):
    """Index just past the `}` matching the one at s[brace].

    A function body ends there and takes no `;`. Thus, when typedef_end looks for the next semicolon, it goes into the
    text that follows. For a run of `static inline` helpers, that text is the body of the NEXT helper. The generator
    then captures half of it and writes it again inside the first.
    """
    i, depth = brace, 0
    while i < len(s):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(s)


def module_types(header_text):
    """The type vocabulary the module's own header defined: callbacks, enums, public structs.

    A new header must keep these, because they are the language of the module, and not its call surface. To move a
    storage struct into the .c, name it in the spec.

    The generator matches the braces of the body, and does not stop at the first `} name;`. A struct with a nested
    anonymous struct closes the nested one first. A stop there takes `} lru;` as a whole type, and leaves the rest of
    the struct behind.
    """
    out, mask = [], code_mask(header_text)
    taken = []  # conditional blocks kept whole, so their other arms are not emitted again
    guard = re.search(IFNDEF_PATTERN, header_text)
    skip = (guard.group(1) if guard else "\0", "PROTOCORE_ENABLE_")
    # A tagged enum or struct at file scope is also the vocabulary of the module, and it is not a typedef. An example is
    # `enum protocore_ptp_msg_type { PROTOCORE_PTP_SYNC = 0x0, ... };` in ptp.h. Without it, the .c that compares
    # against those names does not compile.
    for m in re.finditer(
        r"(?:^/\*\*(?:(?!\*/).)*?\*/\s*)?^(?:typedef\b|(?:enum|struct|union)\s+\w+\s*\{)", header_text, re.M | re.S
    ):
        if not mask[m.end() - 1]:
            continue
        if any(a <= m.start() < b for a, b in taken):
            continue  # another arm of a chain already kept whole
        semi = header_text.find(";", m.end())
        # A tagged form matches through its own `{`; a typedef's brace is still ahead.
        brace = m.end() - 1 if header_text[m.end() - 1] == "{" else header_text.find("{", m.end())
        end = typedef_end(header_text, brace) if brace != -1 and (semi == -1 or brace < semi) else semi + 1
        t = header_text[m.start() : end].strip()
        if re.search(r"\}\s*\w+(Args|Ns|Bind)\s*;\s*$", t):
            continue  # generated shapes, not the module's own
        # A type that the preprocessor CHOOSES is one arm of a choice, as a macro can be. The rawmemcpy module selects
        # proto_mv_word from uint64_t, uint32_t and uint16_t on PROTO_RAW_WORD. When the generator writes each arm with
        # no condition, the file defines the type two times, and it does not compile.
        cond = enclosing_conditional(header_text, m.start(), skip)
        if cond:
            taken.append(cond)
            head = comment_above(header_text, cond[0])
            out.append(((head + "\n") if head else "") + header_text[cond[0] : cond[1]].strip())
            continue
        out.append(t)
    return out


def module_externs(header_text, ns):
    """The data the header published beside its calls: `extern const uint8_t x[32];` and its comment.

    rsa.h and bignum.h show the shape: a golden module exports its namespace AND the constants that a caller compares
    against. An example is `extern const uint8_t protocore_tls13_hrr_random[32];` of tls13_msg. Without it, the module
    and each consumer do not compile, because the .c defines it and the parse reads it. The `extern <X>Ns <X>;` of the
    namespace is not one of these, because the generator writes it.
    """
    out, mask = [], code_mask(header_text)
    for m in re.finditer(r"^extern\s+(?:const\s+)?(\w+)\b[^;{]*;", header_text, re.M):
        # The generator writes the declaration of the namespace, and a module can write it as `extern const <X>Ns <X>;`.
        # Thus this step skips the const form too. If not, the new header declares HttpRoutes two times, and one of the
        # two is const.
        if m.group(1) == ns or not mask[m.start()]:
            continue
        doc = comment_above(header_text, m.start())
        out.append(((doc + "\n") if doc else "") + m.group(0).strip())
    return out


def module_inlines(header_text):
    """The `static inline` helpers the header defined, with the comment above each.

    These emit no external symbol. Thus the one-symbol rule holds, and they go in the new header. Without them, the six
    one-line Statusword predicates of cia402.h go out of the header. Then only the link of the suite that calls them
    shows the error.
    """
    out, mask = [], code_mask(header_text)
    # EMBED_INLINE is `static inline` behind the always_inline attribute (config/platform/compiler_directives.h). Thus
    # the match takes both forms. If it takes only the long form, protocore_json_ok / _length / _c_str of json.h go out,
    # and eight call sites use them.
    for m in re.finditer(r"^(?:static\s+inline|EMBED_INLINE)\b", header_text, re.M):
        if not mask[m.start()]:
            continue
        brace = header_text.find("{", m.end())
        if brace == -1:
            continue
        end = brace_end(header_text, brace)
        doc = comment_above(header_text, m.start())
        out.append(((doc + "\n") if doc else "") + header_text[m.start() : end].strip())
    return out


# only the directive and its line continuations. The doc_above step takes the doc block above it, and anchors on the */
# directly above. The flag re.DOTALL takes all the text between blocks, and thus this pattern does not use it.
#
# A line is "each character but a newline, and a backslash only when no newline follows it". Plain [^\n]* is greedy, and
# it takes the last backslash of a CONTINUED macro. Then the continuation group does not match, and the pattern takes
# only the first line of the macro. The generator then writes the macro with an empty body, such as
# NTLMSSP_CLIENT_DEFAULT_FLAGS of ntlmssp.h. The name stays, and thus dropped_names does not see the fault either.
_MLINE = r"(?:[^\n\\]|\\(?!\n))*"
MACRO = re.compile(r"^#[ \t]*define[ \t]+(\w+)%s(?:\\\n%s)*" % (_MLINE, _MLINE), re.M)


def comment_above(s, at):
    """The comment directly above the line that starts at @p at: a /** */ block, or a run of //.

    A table of wire values usually has one introduction for the whole group, and not one for each entry. Thus the //
    form is as important as the doxygen form. If the step takes only the doxygen form, it drops the sentence that tells
    what the table IS.
    """
    doc = doc_above(s, at)
    if doc:
        return doc
    lines = []
    i = N.line_start(s, at)
    while i > 0:
        prev_end = i - 1
        # A doxygen block can sit above the // run - one names the group, the other explains it.
        if s[:prev_end].rstrip().endswith("*/"):
            block = doc_above(s, prev_end)
            if block:
                lines.insert(0, block)
            break
        prev = N.line_start(s, prev_end)
        text = s[prev:prev_end]
        if not text.lstrip().startswith("//"):
            break
        lines.insert(0, text.rstrip())
        i = prev
    return "\n".join(lines)


def override_block(text, name, start, end):
    """Widen a #define to the `#ifndef NAME ... #endif` that makes it overridable.

    Returns the widened (start, end). A define not written that way comes back unchanged.
    """
    head = text.rfind("\n", 0, start) + 1
    prev = text.rfind("\n", 0, head - 1) + 1 if head else 0
    line = text[prev : head - 1] if head else ""
    if line.strip() != "#ifndef %s" % name:
        return start, end
    close = text.find("\n#endif", end)
    if close < 0:
        return start, end
    stop = text.find("\n", close + 1)
    return prev, (stop if stop >= 0 else len(text))


COND_OPEN = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef)\b", re.M)
COND_ANY = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b", re.M)


def enclosing_conditional(text, pos, skip=()):
    """The innermost `#if ... #endif` that holds @p pos, as (start, end), or None.

    A define that the preprocessor selects is not one define. It is one ARM of a choice. rawmemcpy picks PROTO_RAW_WORD
    from PROTO_WORD_BITS across an #if / #elif / #elif chain. Three separate defines drop the chain, write all three
    with no condition, and the last one wins. Then a 64-bit part moves two bytes at a time, and each width in the file
    is wrong. Thus the step keeps the block whole.

    The step goes over each block whose first line matches @p skip. The include guard and the enable gate both span the
    whole file. Thus they do not take each macro in it.

    A bare `#ifndef NAME` is NOT a choice, for each thing that it wraps. That form is the idiom of a constant that a
    build can override. override_block already widens it when the name matches the define. A second widen here takes
    `#ifndef PROTOCORE_OTHER` around an unrelated define, and joins the two.
    """
    opens = []
    for m in COND_ANY.finditer(text):
        line = text[m.start() : text.find("\n", m.start())]
        word = m.group(1)
        if word in ("if", "ifdef", "ifndef"):
            opens.append((m.start(), line, word))
        elif word == "endif":
            if not opens:
                continue
            start, oline, oword = opens.pop()
            end = text.find("\n", m.start())
            end = len(text) if end < 0 else end + 1
            if oword == "ifndef":
                continue
            if start < pos < end and not any(s in oline for s in skip):
                return start, end
    return None


def module_macros(header_text, guard):
    """The constants the module's header published: lengths, caps, wire values - each contiguous run
    kept as one block, with the comment that introduces it.

    A new header must also keep these. A consumer sizes its buffers with them, and reads what they are from the comment
    above them. The step keeps a run together, because a table of wire values is one thing, and not five. When the parts
    go apart, the table is no longer visible as a table. The step skips the include guard and each item that the config
    owns.
    """
    runs, ends, prev_end = [], [], None
    taken = []  # conditional blocks already emitted whole, so their other arms are not re-emitted
    skip = (guard, "PROTOCORE_ENABLE_")
    for m in MACRO.finditer(header_text):
        name = m.group(1)
        if name == guard or name.endswith("_BORROW"):
            prev_end = None  # a skipped define breaks the run
            continue
        if any(a <= m.start() < b for a, b in taken):
            continue  # another arm of a chain already kept whole
        # A define that the preprocessor CHOOSES is one arm of a choice, and not a constant by itself. Thus the step
        # keeps the whole `#if ... #endif` one time. If not, the arms come out with no condition, and the last arm wins.
        cond = enclosing_conditional(header_text, m.start(), skip)
        if cond:
            taken.append(cond)
            head = comment_above(header_text, cond[0])
            runs.append([head] if head else [])
            runs[-1].append(header_text[cond[0] : cond[1]].strip())
            ends[len(runs) - 1 :] = [cond[1]]
            prev_end = None  # a block ends the run: what follows is a different thing
            continue
        # Contiguous means ONE newline only between this define and the last define that the step keeps. In the header,
        # a blank line tells that the next define is a different thing.
        start, end = override_block(header_text, name, m.start(), m.end())
        gap = header_text[prev_end:start] if prev_end is not None else None
        if gap is not None and gap.strip() == "" and gap.count("\n") <= 1:
            runs[-1].append(header_text[start:end].strip())
        else:
            head = comment_above(header_text, start)
            runs.append([head] if head else [])
            runs[-1].append(header_text[start:end].strip())
        ends[len(runs) - 1 :] = [end]
        prev_end = end
    return [group_closed("\n".join(r), header_text, e) for r, e in zip(runs, ends)]


# A doxygen group opener, and its closer on a line of its own: `///@{` ... `///@}`, `/** @} */`.
GROUP_OPEN = re.compile(r"@\{")
GROUP_CLOSE = re.compile(r"@\}")


def group_close_line(text):
    """The first line of text that holds more than space, when it is a comment that closes a doxygen group."""
    line = text.lstrip().split("\n", 1)[0]
    return line if line.startswith(("///", "/**", "*")) and "@}" in line else None


def group_closed(run, header_text, end):
    """A run whose comment opened a doxygen group, with the group's closing line put back.

    comment_above takes the `/** @name ... */ ///@{` that starts a table of wire values, and the run ends at its
    last #define. Thus the `///@}` on the next line is outside both, and this step keeps it. If not, each define
    after the group in the new header reads as a part of the group.
    """
    if not GROUP_OPEN.search(run) or GROUP_CLOSE.search(run):
        return run
    return run + "\n" + (group_close_line(header_text[end:]) or "///@}")


# The persistent end that gives the bytes of the module. protocore_config.h states the rule beside
# PROTOCORE_QUIC_CONN_CTX_BORROW. Key material takes the secure end, and all other data takes the plaintext end. The
# scanner cannot read which data a module holds. Thus it writes "secure", and a person edits the spec.
POOLS = {
    "secure": {
        "call": "protocore_secure_persist_span",
        "include": '#include "mmgr/secure/secure.h"',
        "why": "// The persistent end that holds the key material of this module.",
    },
    "plaintext": {
        "call": "protocore_plaintext_persist_span",
        "include": '#include "mmgr/plaintext/plaintext.h"',
        "why": "// The persistent end that holds the state of this module.",
    },
}


def camel(mod):
    return "".join(p.capitalize() for p in re.split(r"[_\-]", mod) if p)


def snake(obj):
    """The namespace object, as the flat name of its borrow and its regions.

    `SshAppServer` -> `ssh_app_server`. The file leaf is not unique across the tree. Three modules have the name
    server.c, and two have the name client.c. Thus a borrow with the name of the leaf collides in protocore_config.h,
    where one global namespace holds each constant. The object name is already unique, because it is the symbol that the
    module exports.
    """
    return re.sub(r"(?<=[^A-Z_])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", obj).lower()


INTERNAL_INIT = re.compile(r"\.internal\s*=\s*&\w+")


def internal_init_end(text, end):
    """Where a `.internal = &x` member that ends at end stops: after its space and its comma, when only space and
    the `}` of the initializer come next. None when the member does not end the initializer."""
    after = end
    while after < len(text) and text[after].isspace():
        after += 1
    if after < len(text) and text[after] == ",":
        close = after + 1
        while close < len(text) and text[close].isspace():
            close += 1
        return after + 1 if close < len(text) and text[close] == "}" else None
    return after if after < len(text) and text[after] == "}" else None


def blank_start(text, pos, at):
    """The first position at or after at, where only space and tabs come between it and pos."""
    while pos > at and text[pos - 1] in " \t":
        pos -= 1
    return pos


def internal_init_start(text, start, at):
    """(where the removal of a `.internal = &x` member at start begins, the line break that it removes).

    The removal takes the space and tabs before the member, one line break, the space and tabs before that break,
    and one comma. It does not go back past at.
    """
    start = blank_start(text, start, at)
    brk = ""
    if start > at and text[start - 1] == "\n":
        brk_at = start - 2 if start - 1 > at and text[start - 2] == "\r" else start - 1
        brk, start = text[brk_at:start], blank_start(text, brk_at, at)
    if start > at and text[start - 1] == ",":
        start -= 1
    return start, brk


def drop_internal_init(text):
    """text without each `.internal = &x` member that ends an initializer.

    The comma before the member goes, with the space and one line break between them. A line break stays when a
    `#` comes after the last line break before the member, because that break ends a directive.
    """
    out, at = [], 0
    for m in INTERNAL_INIT.finditer(text):
        end = internal_init_end(text, m.end())
        if m.start() < at or end is None:
            continue
        start, brk = internal_init_start(text, m.start(), at)
        keep = brk and text.rfind("#", 0, start) > text.rfind("\n", 0, start)
        out.append(text[at:start])
        out.append(brk if keep else "")
        at = end
    out.append(text[at:])
    return "".join(out)


def skip_space(text, pos):
    """The first position at or after pos that does not hold space."""
    while pos < len(text) and text[pos].isspace():
        pos += 1
    return pos


def self_alias_at(body, eq, at):
    """(start, end) of the declaration `T name = name;` and its line break, whose `=` is at eq, or None.

    The declaration starts at or after at. A type of words, space and `*` opens on a letter or `_` and comes before
    the name. Only space and tabs come between the `;` and the line break.
    """
    head = body[at:eq].rstrip()
    cut = word_before(head)
    name, name_at = head[cut:], at + cut
    run_at = name_at
    while run_at > at and (body[run_at - 1].isalnum() or body[run_at - 1] in "_ \t*"):
        run_at -= 1
    letter = run_at
    while letter < name_at and not (body[letter].isalpha() or body[letter] == "_"):
        letter += 1
    if not name or letter >= name_at:
        return None
    start = letter
    while start > run_at and body[start - 1] in " \t":
        start -= 1
    pos = skip_space(body, eq + 1)
    if not body.startswith(name, pos):
        return None
    pos = skip_space(body, pos + len(name))
    if not body.startswith(";", pos):
        return None
    pos += 1
    while pos < len(body) and body[pos] in " \t":
        pos += 1
    return (start, pos + 1) if body.startswith("\n", pos) else None


def drop_self_aliases(body):
    """body without each declaration `T name = name;`, and the count of them."""
    out, at, count = [], 0, 0
    eq = body.find("=")
    while eq >= 0:
        span = self_alias_at(body, eq, at)
        if span:
            out.append(body[at : span[0]])
            at, count = span[1], count + 1
        eq = body.find("=", max(eq + 1, at))
    out.append(body[at:])
    return "".join(out), count


def member_names(body):
    """The name of each member that a struct body declares: the word just before each `;`.

    A declaration starts at the start of a line after the last `;` that gave a name. It holds no `/` and no `;`
    before its name.
    """
    names, at = [], 0
    semi = body.find(";")
    while semi >= 0:
        head = body[at:semi].rstrip()
        cut = word_before(head)
        word_at = at + cut
        line_at = body.rfind("\n", 0, word_at) + 1
        lead = body[line_at:word_at]
        if cut < len(head) and line_at >= at and ";" not in lead and "/" not in lead:
            names.append(head[cut:])
            at = semi + 1
        semi = body.find(";", semi + 1)
    return names


def param_parts(a):
    """(type, name, array suffix) of one parameter, or None.

    The name is the last word. An array suffix `[...]` with no `]` inside can follow it, with space between.
    """
    head, arr = a.rstrip(), ""
    if head.endswith("]"):
        open_at = head.rfind("[")
        if open_at >= 0 and "]" not in head[open_at:-1]:
            head, arr = head[:open_at].rstrip(), head[open_at:]
    if arr and word_before(head) == len(head):
        head, arr = a.rstrip(), ""
    cut = word_before(head)
    return (head[:cut], head[cut:], arr) if cut < len(head) and "\n" not in head[:cut] else None


def parse_params(txt):
    out = []
    for a in N.split_args(txt):
        a = a.strip()
        if not a or a == "void":
            continue
        parts = param_parts(a)
        if parts:
            out.append({"type": parts[0].strip(), "name": parts[1], "arr": parts[2]})
    return out


def doc_above(s, at):
    """The doxygen block immediately above the declaration that starts at @p at, or ''."""
    head = s[:at].rstrip()
    if not head.endswith("*/"):
        return ""
    start = head.rfind("/**")
    return head[start:] if start != -1 else ""


def doc_tags(block):
    """A doxygen block split into its @brief, its @param texts by name, and its @return.

    The golden header keeps the prose that the module already has. A converted header that drops it changes a surface
    with documents into a surface with no documents.
    """
    body = re.sub(r"\*/\s*$", "", re.sub(r"^\s*/\*\*", "", block))
    body = "\n".join(re.sub(r"^\s*\*\s?", "", ln).strip() for ln in body.splitlines())
    tags, params, brief, ret = re.split(r"(?m)^@", body)[1:], {}, "", ""
    for t in tags:
        t = re.sub(r"\s+", " ", t).strip()
        if t.startswith("brief "):
            brief = t[6:].strip()
        elif t.startswith("param "):
            rest = t[6:].strip()
            rest = re.sub(r"^\[[^\]]*\]\s*", "", rest)  # @param[out] name text
            name, _, text = rest.partition(" ")
            params[name] = text.strip()
        elif t.startswith("return"):
            ret = t.split(" ", 1)[1].strip() if " " in t else ""
    return brief, params, ret


def one_line(text, cap=92):
    """Doc prose as one clause, trimmed to fit a member comment."""
    text = re.sub(r"@[a-z]+\s+", "", re.sub(r"\s+", " ", text)).strip().rstrip(".")
    if len(text) > cap:
        text = text[:cap].rsplit(" ", 1)[0] + " ..."
    return text


def first_sentence(text):
    """A doc block's opening sentence, whole. The full stop must end a word, and the start of another sentence or
    nothing must come after it. Thus "e.g." mid-clause does not end it."""
    text = re.sub(r"@[a-z]+\s+", "", re.sub(r"\s+", " ", text)).strip()
    m = re.search(r"(?<=[A-Za-z0-9)\]])\.(?=\s+[A-Z]|$)", text)
    return (text[: m.start()] if m else text).rstrip(".")


def lead_lower(text):
    """The clause with a lowercase first word, unless that word is a name or an initialism."""
    if not text or not text[0].isupper():
        return text
    first = text.split(" ", 1)[0]
    if first.isupper() or any(c.isupper() for c in first[1:]) or "_" in first:
        return text
    return text[0].lower() + text[1:]


def sentence(text, fallback):
    """A @brief as a sentence: the prose if there is any, and a full stop unless the trim removed it."""
    text = text or fallback
    return text if text.endswith("...") else text + "."


# An entry on the Ns shape: `void (*name)(struct XInternal *ctx);` inside the namespace struct.
# An entry already on the golden shape, used to tell "Ns" from "already done".
GOLDEN_ENTRY = re.compile(r"\(\*const \w+\)\(uint8_t \*(?:restrict )?work\)")

NS_ENTRY = re.compile(r"^[ \t]*void[ \t]*\(\*(?:const[ \t]+)?(\w+)\)\((?=[^)]*Internal[ \t]*\*)[^)]*\)[ \t]*;", re.M)
NS_HANDLE = re.compile(r"^[ \t]*struct[ \t]+\w+Internal[ \t]*\*[ \t]*internal[ \t]*;[^\n]*\n", re.M)


def ns_entries(header_text):
    """The entries an already-Ns header declares, in the order the namespace lists them."""
    out = []
    mask = code_mask(header_text)
    for m in NS_ENTRY.finditer(header_text):
        if not mask[m.start()]:
            continue
        out.append(m.group(1))
    return out


def find_suites(hpath, mod):
    """The suite directories that test this module, the mirror path first.

    The test of a module is at the mirror of its own path. Thus src/a/b/c.c has its test in test/unit/src/a/b/test_c/,
    and `env add` enforces this. A match of `test_<mod>` at each place under test/ returns each module with the same
    leaf. The module ssh/app/client then gets the suites of ssh/client and protocols/transport too. The gen step then
    writes the runner of an unrelated suite, and changes its call sites.

    The walk stays as the fallback for a suite that is not yet on the mirror. The step uses it only when the mirror
    holds nothing.
    """
    rel_h = os.path.relpath(hpath, R).replace("\\", "/")
    mirror = os.path.join(R, "test", "unit", *os.path.dirname(rel_h).split("/"), "test_" + mod)
    if os.path.isdir(mirror):
        return [os.path.relpath(mirror, R).replace("\\", "/")]
    # a module whose directory has its own name has its mirror one level up: src/a/b/b.c -> test/unit/src/a/test_b
    parent = os.path.dirname(os.path.dirname(rel_h))
    up = os.path.join(R, "test", "unit", *parent.split("/"), "test_" + mod) if parent else ""
    if up and os.path.isdir(up):
        return [os.path.relpath(up, R).replace("\\", "/")]
    out = []
    for dp, dns, _ in os.walk(os.path.join(R, "test")):
        for d in dns:
            if d == "test_" + mod:
                out.append(os.path.relpath(os.path.join(dp, d), R).replace("\\", "/"))
    return out


def scan_ns(hpath):
    """The spec for a module already on the Ns shape: only the signatures and the handle change.

    The step keeps the args and result members as they are. Thus no call site must state its operands again, because the
    conversion is the borrow, and it is not a new call surface.
    """
    s = io.open(hpath, encoding="utf-8").read()
    mod = os.path.splitext(os.path.basename(hpath))[0]
    gate = find_gate(s)
    ns = re.search(NS_TYPEDEF_END_PATTERN, s)
    obj = re.search(r"^\s*extern\s+(?:const\s+)?\w+Ns\s+(\w+)\s*;", s, re.M)
    cpath = hpath[:-1] + "c"
    csrc = io.open(cpath, encoding="utf-8").read() if os.path.exists(cpath) else ""
    suites = find_suites(hpath, mod)
    # The borrow, the region macros and the span accessor get their names from the OBJECT, and not from the file leaf.
    # Three modules have the name server.c, and two have the name client.c, and protocore_config.h holds one global
    # namespace. Thus a borrow with the name of the leaf collides with the borrow of another module.
    name = snake(obj.group(1)) if obj else mod
    return {
        "from": "ns",
        "module": name,
        "ns": ns.group(1) if ns else camel(mod) + "Ns",
        "object": obj.group(1) if obj else camel(mod),
        "gate": gate,
        "header": os.path.relpath(hpath, R).replace("\\", "/"),
        "source": os.path.relpath(hpath, R).replace("\\", "/")[:-1] + "c",
        "borrow": PROTOCORE_BORROW_FORMAT % name.upper(),
        "pool": "secure",
        "suites": suites,
        "owns_state": ns_owns_state(csrc),
        "span": WORK_NAME_FORMAT % name,
        "entries": [{"entry": e} for e in ns_entries(s)],
    }


def seat_defaults(spec, pre):
    """The lines that put a non-zero default in the carved region, and the members they name.

    A borrow arrives with zeros. `defaults` states a member and its value. `seed` states whole statements, for a default
    that no assignment can give, such as an array or a string. Both run one time, where the step divides the region,
    before each entry that reads it.
    """
    seat = "".join(
        "            %s_CTX(s_own.span)->%s = %s;\n" % (pre, k, v)
        for k, v in sorted((spec.get("defaults") or {}).items())
    )
    seat += "".join(
        "            %s\n" % st.replace("CTX->", "%s_CTX(s_own.span)->" % pre) for st in (spec.get("seed") or [])
    )
    if seat:
        seat = "            // A borrow arrives zeroed, and these do not start at zero.\n" + seat
    named = set(spec.get("defaults") or {})
    named |= {m for st in (spec.get("seed") or []) for m in re.findall(r"CTX->(\w+)", st)}
    return seat, named


def ns_owns_state(csrc):
    """Does an ns-stage module hold state.

    Two shapes hold it: a `struct <X>Storage` reached through the Internal handle, and a file-static
    `<X>Ctx` beside it. Either one is state that belongs in the borrow.
    """
    return bool(re.search(r"(?:struct\s+\w+Storage\b|\}\s*\w+Storage\s*;)", csrc)) or bool(find_context(csrc))


GATE_TOKEN = re.compile(r"PROTOCORE_(?:ENABLE|TLS|HAS)_\w+")


def find_gate(s):
    """The header's enable gate, as the whole `#if` condition.

    A compound condition is the gate as the header writes it. The gate of tls13_msg.h is `#if (PROTOCORE_ENABLE_HTTP3
    || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)`, and key_schedule.h has the same gate. A match of a bare token after `#if`
    skips that line, and takes the next `#if` in the file, which is an inner capability arm. Then the new tls13_msg is
    under PROTOCORE_ENABLE_PQC_KEX, and each build without it loses the module. `#ifdef` / `#ifndef` do not match. Thus
    the step does not read the include guard as a gate.

    A header with NO gate returns "". The gate is the FIRST conditional after the include guard, AND it closes only at
    the end of the header. Both conditions are necessary. http_route starts with `#if PROTOCORE_ENABLE_WEBSOCKET` around
    one include, and tcp starts with `#if PROTOCORE_ENABLE_TCP_CLIENT` around one declaration. Each condition alone
    takes an inner arm as the gate of the module.
    """
    m = re.search(r"^[ \t]*#[ \t]*(?:if\w*|endif)\b[^\n]*", s[guard_end(s) :], re.M)
    if not m or not re.match(r"^[ \t]*#[ \t]*if[ \t]", m.group(0)):
        return ""
    cond = re.sub(r"/\*.*?\*/", " ", m.group(0).split(None, 1)[-1].lstrip("if \t"))
    cond = re.sub(r"//.*$", "", cond).strip()
    if cond.endswith("\\") or not GATE_TOKEN.search(cond):
        return ""
    return cond if wraps_body(s, guard_end(s) + m.end()) else ""


def guard_end(s):
    """Just past the include guard's `#define`, where the header's own text begins."""
    m = re.search(r"^[ \t]*#[ \t]*ifndef[ \t]+(\w+)[ \t]*\n[ \t]*#[ \t]*define[ \t]+\1\b[^\n]*\n", s, re.M)
    return m.end() if m else 0


def wraps_body(s, at):
    """Does the `#if` ending at @p at close only at the end of the header.

    A module with no gate starts with an inner capability arm: `#if PROTOCORE_ENABLE_WEBSOCKET` of http_route around one
    include, and `#if PROTOCORE_ENABLE_TCP_CLIENT` of tcp around one declaration. If the step takes the first condition
    that it finds, the new module is under that arm, and each build without it loses the module. The gate of the module
    is the conditional whose `#endif` is directly before the `#endif` of the include guard.
    """
    depth = 0
    for m in re.finditer(r"^[ \t]*#[ \t]*(if\w*|endif)\b[^\n]*", s[at:], re.M):
        if m.group(1).startswith("if"):
            depth += 1
            continue
        if depth:
            depth -= 1
            continue
        # The gate's own #endif. Only the linkage close and the include guard's #endif may follow
        # it - a declaration after it is one this condition does not cover. So it is not the gate.
        rest = re.sub(r"/\*.*?\*/|//[^\n]*", " ", s[at + m.end() :], flags=re.S)
        rest = re.sub(r"^[ \t]*PROTOCORE_(?:BEGIN|END)_DECLS[ \t]*$", "", rest, flags=re.M)
        return re.sub(r"^[ \t]*#[ \t]*endif\b[^\n]*$", "", rest, count=1, flags=re.M).strip() == ""
    return False


def outside_conditionals(s, at, gate=None):
    """Back @p at out of any `#if` it sits inside, but never out of the module's OWN gate.

    A definition that each build needs cannot be under a capability gate. The first entry of ConnPool is obs_bump, under
    PROTOCORE_ENABLE_OBSERVABILITY. An accessor above it then compiles only with observability on. But the enable gate
    of the module is different. The whole file and its includes are inside it, and nothing outside it names this module.
    A step back out of THAT gate puts the accessor above the include that declares the pool call of the accessor.
    """
    depth, tops = 0, []
    for m in re.finditer(r"^[ \t]*#[ \t]*(if\w*|endif)\b[^\n]*", s[:at], re.M):
        if m.group(1).startswith("if"):
            tops.append(m)
            depth += 1
        else:
            depth -= 1
            if tops:
                tops.pop()
            if depth < 0:  # an #endif whose #if is above the region scanned
                depth, tops = 0, []
    # outermost first; stop at the one that tests the module's own gate
    for m in tops:
        if gate and gate in m.group(0):
            continue
        return comment_start(s, m.start())
    return at


def comment_start(s, at):
    """Index of the top of the comment block written directly above s[at], or at itself.

    A comment on the line above a function describes that function. Thus an insertion at the signature puts the comment
    above the inserted text, and the comment then describes the wrong thing.
    """
    i = at
    while True:
        head = s.rfind("\n", 0, i - 1)
        line = s[head + 1 : i - 1] if head != -1 else s[: i - 1]
        t = line.strip()
        if t.startswith("//"):
            i = head + 1
            continue
        if t.endswith("*/"):
            k = s.rfind("/*", 0, i)
            if k == -1:
                return i
            j = s.rfind("\n", 0, k)
            if s[j + 1 : k].strip():
                return i
            i = j + 1
            continue
        return i


def rename_handle(s):
    """`ctx` becomes `work` where it is the handle, and stays where it is not.

    Two shapes only. The first is the parameter of the handle, which the two arrow rewrites above already changed to
    `uint8_t *ctx`, and which a `,` or `)` closes. The second is a bare `ctx` that goes directly to a sibling entry, as
    an argument between parentheses only.

    All other text keeps the name. A rename of each match also takes `void *ctx;` as a MEMBER of an unrelated struct,
    such as the opaque handler context of UdpBind. It then changes the DECLARATION, and each `b->ctx` reader keeps the
    old name, because `>` guards it. The same rewrites also give `uint8_t *ctx;` where the handle is a member of a
    marshal record, and that is also a member.
    """
    s = re.sub(r"(uint8_t \*(?:restrict )?)ctx(?=\s*[,)])", r"\1work", s)
    return re.sub(r"([(,]\s*)ctx(?=\s*[),])", r"\1work", s)


def guard_borrow(s, pre):
    """Nothing. The borrow cannot be null. Thus an entry never checks it.

    Storage comes from the caller. The TU has a static_assert that the bytes it gets cover its regions. The arena adds
    each borrow before the build of the program. Thus a short pool is a build failure, and not a run-time case. Thus the
    generator writes no null check into an entry, because such a check is a branch that cannot run.
    """
    del pre
    return s


def void_work(s):
    """`(void)work;` for an entry that never reaches the borrow.

    An entry takes the borrow, also when it does not read it. Thus an entry that reads only the namespace does not name
    the parameter. The cast tells that the entry does not use the parameter, and that this is correct.
    """
    mask = code_mask(s)
    out, at = [], 0
    for m in re.finditer(r"^(?:static )?void \w+\(uint8_t \*(?:restrict )?work\)[ \t]*\r?\n\{", s, re.M):
        if not mask[m.start()]:
            continue
        brace = m.end() - 1
        end = brace_end(s, brace)
        body = s[brace + 1 : end]
        bmask = code_mask(body)
        if any(bmask[k.start()] for k in re.finditer(r"(?<![\w.>-])work(?![\w])", body)):
            continue
        out.append(s[at : brace + 1] + "\n    (void)work;")
        at = brace + 1
    return "".join(out) + s[at:]


def gen_ns(spec):
    """Rewrite an Ns module to the golden shape, in place. Header first, then the source."""
    obj, notes = spec["object"], []
    hp = os.path.join(R, spec["header"].replace("/", os.sep))
    cp = os.path.join(R, spec["source"].replace("/", os.sep))
    h = io.open(hp, encoding="utf-8").read()
    c = io.open(cp, encoding="utf-8").read()
    PRE = spec["module"].upper()

    # The handle is a storage pointer and a namespace pointer. A member beyond those two is state, and it goes in the
    # storage struct of the borrow. Thus move the member before the removal of the handle, or the member goes out.
    hs = re.search(r"^struct\s+\w+Internal\s*\n\{(.*?)\n\};", c, re.M | re.S)
    if hs:
        held = member_names(hs.group(1))
        extra = [x for x in held if x not in ("store", "ns")]
        if extra:
            notes.append(
                "REFUSED: the handle also holds %s. Move those into the storage struct the borrow\n"
                "  carries, rewrite `ctx->%s` to the context, then re-run."
                % (", ".join("`%s`" % x for x in extra), extra[0])
            )
            return notes

    # the entry members take the borrow, and take it const: the build fixes the table
    h2 = NS_ENTRY.sub(lambda m: TABLE_MEMBER_FORMAT % m.group(1), h)
    # the opaque handle is what the borrow replaces
    h2 = NS_HANDLE.sub("", h2)
    # and its forward declaration, with the doc comment of the handle, when nothing else names it. A comment with `@var
    # <X>Ns::` documents the NAMESPACE, and not the handle, and it is only by chance above the declaration. Thus the
    # step keeps it. If not, the whole HttpNs member list goes out.
    if not re.search(r"\bInternal\b", NS_ENTRY.sub("", h2)):

        def _drop_fwd(m):
            doc = m.group(1) or ""
            return doc if re.search(r"@var\s+\w+Ns::", doc) else ""

        h2 = re.sub(
            r"((?:^[ \t]*/\*\*(?:(?!\*/).)*?\*/[ \t\r]*\n)?)^[ \t]*struct\s+\w+Internal\s*;[^\n]*\n",
            _drop_fwd,
            h2,
            flags=re.M | re.S,
        )
    # the blank line the removed member left above the closing brace
    h2 = re.sub(r"\n[ \t]*\r?\n(\}\s*\w+Ns\s*;)", r"\n\1", h2)
    h2 = re.sub(r"^[ \t]*\* @var \w+Ns::internal[^\n]*\n", "", h2, flags=re.M)
    if spec.get("owns_state") and ("protocore_%s_span" % spec["module"]) not in h2:
        decl = (
            "\n/**\n"
            " * @brief The %s bytes this module's state lives in.\n"
            " *\n"
            " * Stated beside the namespace rather than on it: an entry takes a borrow, and this is where\n"
            " * that borrow comes from. Taken once from the end of the pool, which no mark and no release\n"
            " * walks, so the state lasts the life of the program.\n"
            " *\n"
            " * @return the span, or NULL while the pool was short - which every entry refuses.\n"
            " */\n"
            "uint8_t *protocore_%s_span(void);\n"
        ) % (spec["borrow"], spec["module"])
        m = re.search(r"^extern\s+(?:const\s+)?\w+Ns\s+\w+\s*;[^\n]*\n", h2, re.M)
        if m:
            h2 = h2[: m.end()] + decl + h2[m.end() :]
    if h2 != h:
        emit(hp, h2)
    notes.append("header: %d entries take the borrow" % len(spec["entries"]))

    # The handle type IS the borrow at each place that names it. Such a place is the single parameter of an entry, or a
    # private helper that takes it with its operands. It can also be a local that a fixed-signature callback binds,
    # because the callback has no parameter for it.
    c2 = re.sub(r"struct\s+\w+Internal\s*\*(?:restrict\s+)?(\w+)", r"uint8_t *\1", c)
    c2 = re.sub(r"struct\s+\w+Internal\s*\*\s*(\w+)", r"uint8_t *\1", c2)
    # A callback with no source of a borrow calls the accessor, as each other caller outside the entries of the module
    # does. The instance that the module declared for its handle. Its address comes in two shapes: bound to a local, and
    # given directly to a helper as an argument.
    inst = re.search(r"static\s+(?:struct\s+)?\w+Internal\s+(s_\w+)\s*=", c)
    # A _Static_assert sized against a member of the storage instance outlives that instance, and
    # has to stay a constant expression. So it asks the type and not an object.
    store = re.search(r"static\s+(?:struct\s+)?(\w+Storage)\s+(s_\w+)\s*[=;]", c)
    # The form of the storage type, from the ORIGINAL source. `struct <X>Storage { ... };` has a tag, and `typedef
    # struct { ... } <X>Storage;` has none. The name `struct <X>Storage` for a type with no tag declares a different,
    # incomplete type. After the rewrites below, the read finds the `struct` that this function adds. It then takes a
    # module with no tag for a module with a tag.
    storage_tagged = bool(re.search(r"struct\s+\w+Storage\b", c))
    if store:
        sname = (STRUCT_KEYWORD if storage_tagged else "") + store.group(1)
        c2 = re.sub(r"sizeof\(%s\.(\w+)\)" % re.escape(store.group(2)), r"sizeof(((%s *)0)->\1)" % sname, c2)
        # Whatever still names the instance reads the region instead. A caller here has no handle -
        # it is a callback with a fixed signature - so it asks the accessor for the borrow.
        c2 = re.sub(
            r"(?<![\w.>-])%s\.(?=\w)" % re.escape(store.group(2)),
            "%s_CTX(protocore_%s_span())->" % (PRE, spec["module"]),
            c2,
        )
    if inst:
        # The same read through the internal instance: its store hop is the context itself now.
        c2 = re.sub(
            r"(?<![\w.>-])%s\.store->" % re.escape(inst.group(1)),
            "%s_CTX(protocore_%s_span())->" % (PRE, spec["module"]),
            c2,
        )
        # and its ns hop is the namespace, by its name. A function that is not an entry reads the instance directly, as
        # `s_sshtr.ns->slot = i` does. The step below deletes the instance. Thus these must change, or they name an
        # identifier that is no longer there.
        c2 = re.sub(r"(?<![\w.>-])%s\.ns->" % re.escape(inst.group(1)), "%s." % obj, c2)
    # Where the file of the module passes the handle on, it now passes a borrow. A module that holds state has an
    # accessor. The generator writes no accessor for a stateless module. Thus such a module passes the same nominal
    # buffer that its external callers pass. If it names the accessor, the file calls a function that nothing defines.
    own_borrow = SPAN_CALL_FORMAT % spec["module"] if spec.get("owns_state") else spec["span"]
    if inst:
        c2 = re.sub(
            r"&%s\b(?=\s*[,)])" % re.escape(inst.group(1)),
            lambda m: (
                m.group(0) if re.search(r"\.internal\s*=\s*$", c2[max(0, m.start() - 32) : m.start()]) else own_borrow
            ),
            c2,
        )
    c2 = re.sub(
        r"uint8_t \*(\w+)\s*=\s*&s_\w+\s*;",
        lambda m: "uint8_t *%s = %s;" % ("work" if m.group(1) == "ctx" else m.group(1), own_borrow),
        c2,
    )
    # the namespace goes by its name, and the state goes through the borrow
    #
    # Anchored: `ctx` here is the handle of the entry, and not a MEMBER with the name ctx. Without the anchor, these
    # match `m->ctx->store->x` on a marshal record, and give `m-><PRE>_CTX(work)->x`, a member access on a macro. The
    # step reports a record that holds the handle, and a person converts it.
    c2 = re.sub(r"(?<![\w.>-])ctx->ns->", "%s." % obj, c2)
    if spec.get("owns_state"):
        c2 = re.sub(r"(?<![\w.>-])ctx->store->", "%s_CTX(work)->" % PRE, c2)
    elif re.search(r"(?<![\w.>-])ctx->store->\w+", c2):
        # No context is there. Thus the step writes no <PRE>_CTX macro, and a rewrite of these names a macro that is not
        # there. A `store` on a module that holds no state points at a const object, such as the shared digit table of
        # hex. The module decides where to read it from.
        reads = sorted({m.group(0) for m in re.finditer(r"(?<![\w.>-])ctx->store->\w+", c2)})
        notes.append(
            "HAND: this module holds no state, so there is no %s_CTX to read through, but it has "
            "%s. A store on a stateless module points at something const; read it by its own name."
            % (PRE, ", ".join("`%s`" % x for x in reads))
        )

    # The same two handles, whole and not dereferenced. These run after the arrow rules above. Thus they cannot take the
    # prefix of a `ctx->store->x`. The negative lookahead keeps them off each text that is still a dereference.
    c2 = re.sub(r"(?<![\w.>-])ctx->ns(?!\s*->)", "&%s" % obj, c2)
    if spec.get("owns_state"):
        c2 = re.sub(r"(?<![\w.>-])ctx->store(?!\s*->)", "%s_CTX(work)" % PRE, c2)
    c2 = re.sub(r"^[ \t]*\(void\)ctx;[ \t]*\r?\n", "", c2, flags=re.M)
    c2 = rename_handle(c2)

    # A storage struct has one of two forms: `struct <X>Storage { ... };` with a tag, or `typedef struct { ... }
    # <X>Storage;` with no tag. Thus the read takes both forms. If it takes only the tagged form, a module with no tag
    # gets the accessor and the `<PRE>_CTX(work)` reads, but no carve. The file then names a macro that nothing defines,
    # and ssh/client is that shape.
    stor = re.search(r"struct\s+(\w+Storage)\b", c) or re.search(r"\}\s*(\w+Storage)\s*;", c)
    if stor and spec.get("owns_state"):
        ctype = (STRUCT_KEYWORD if storage_tagged else "") + stor.group(1)
        # the carve of the borrow is for the storage struct
        block = (
            "// The caller's borrow, split: the context at its offset. One pointer arrives and every\n"
            "// region is that pointer plus a compile-time offset, so the assert below proves the span\n"
            "// covers them before anything runs.\n"
            "#define %s_OFF_CTX 0u\n"
            "static_assert(%s_OFF_CTX + sizeof(%s) <= %s,\n"
            '              "%s is short of the module context - raise it in protocore_config.h, which"\n'
            '              " sums it into its arena");\n\n'
            "// The region, at its offset in the caller's borrow.\n"
            "#define %s_CTX(w) ((%s *)(void *)((w) + %s_OFF_CTX))\n"
        ) % (PRE, PRE, ctype, spec["borrow"], spec["borrow"], PRE, ctype, PRE)
        m = re.search(r"^static\s+(?:struct\s+)?\w+Storage\s+\w+\s*;[ \t]*\r?\n", c2, re.M)
        init = re.search(r"^static\s+(?:struct\s+)?\w+Storage\s+(\w+)\s*=\s*\{(.*?)\};", c2, re.M | re.S)
        if init:
            # A borrow arrives with zeros. Thus each value that the initializer gave goes out, unless the spec tells the
            # value. The carve then puts the value in place one time, before an entry can read the region.
            seeded = set(re.findall(r"\.(\w+)\s*=", init.group(2)))
            # A member that a raw seed statement names also gets its value, but not by an assignment.
            stated = set(spec.get("defaults") or {})
            stated |= {m for st in (spec.get("seed") or []) for m in re.findall(r"CTX->(\w+)", st)}
            missing = sorted(seeded - stated)
            if missing:
                notes.append(
                    "REFUSED: %s seeds %s and a borrow arrives zeroed. State them in the spec as\n"
                    '  "defaults": {"%s": "<value>"} so the carve seats them, then re-run.'
                    % (init.group(1), ", ".join("`%s`" % x for x in missing), missing[0])
                )
                return notes
            c2 = c2[: init.start()] + ("static %s %s;" % (ctype, init.group(1))) + c2[init.end() :]
            notes.append("the initializer's defaults move to the carve: " + ", ".join(sorted(stated)))
            # the instance is the plain declaration now, and the search above ran before the strip
            m = re.search(r"^static\s+(?:struct\s+)?\w+Storage\s+\w+\s*;[ \t]*\r?\n", c2, re.M)
        if m:
            inst = re.match(r"^static\s+(?:struct\s+)?\w+Storage\s+(\w+)\s*;", c2[m.start() : m.end()])
            c2 = c2[: m.start()] + block + c2[m.end() :]
            notes.append("the storage struct is now the context the borrow carries")
            # A function that is not an entry has no borrow to take. Thus, after the change, a direct read of the
            # instance names an identifier that the borrow replaced.
            left = (
                sorted({k.group(0) for k in re.finditer(r"(?<![\w.>-])%s\s*\.\s*\w+" % re.escape(inst.group(1)), c2)})
                if inst
                else []
            )
            for x in left:
                notes.append(
                    "HAND: `%s` is read outside an entry - that instance is the borrow now. "
                    "Read it through %s_CTX(protocore_%s_span())." % (x, PRE, spec["module"])
                )
        else:
            notes.append(
                "REFUSED: no `static %sStorage <name>;` to carve the borrow for - the "
                "instance is not in the shape this reads." % obj
            )
            return notes

    # the opaque handle and its instance are what the borrow replaces
    c2 = re.sub(r"/\*\*(?:(?!\*/).)*?\*/\s*\nstruct\s+\w+Internal\s*\n\{[^}]*\};\n", "", c2, flags=re.S)
    c2 = re.sub(r"^struct\s+\w+Internal\s*\n\{[^}]*\};[ \t]*\r?\n", "", c2, flags=re.M | re.S)
    c2 = re.sub(r"^static\s+struct\s+\w+Internal\s+\w+\s*=\s*\{[^}]*\};[ \t]*\r?\n", "", c2, flags=re.M | re.S)
    # The designated initializer can have its own comma at the end. A pattern that anchors directly on the closing brace
    # does not get to that comma. Then the member stays, and it names a deleted handle.
    c2 = drop_internal_init(c2)

    c2 = drop_empty_else(c2)

    defined = "uint8_t *protocore_%s_span(void)\n{" % spec["module"]
    if spec.get("owns_state") and defined not in c2:
        pool = POOLS[spec.get("pool", "secure")]
        # A default that is not zero gets its value here, where the carve divides the region. It runs one time, and each
        # entry that reads the region runs after it.
        seat, _named = seat_defaults(spec, PRE)
        acc = (
            "\n// --- the program's shared state, beside the namespace not on it -------------\n\n"
            "// The one owned instance, private to this TU: the pointer to the bytes this module took for\n"
            "// itself. A caller that hands in its own borrow never reaches it.\n"
            "typedef struct\n{\n"
            "    uint8_t *span; ///< %s persistent bytes, or null while the pool was short\n"
            "} %sOwnCtx;\nstatic %sOwnCtx s_own;\n\n"
            "// Not an entry: an entry takes a borrow and this is where that borrow comes from.\n"
            "uint8_t *protocore_%s_span(void)\n{\n"
            "    if (s_own.span == NULL)\n    {\n"
            "        protocore_span sp = %s(%s);\n"
            "        if (span.ok(sp))\n        {\n            s_own.span = sp.buf;\n%s        }\n    }\n"
            "    return s_own.span; // null while the pool was short, which every entry refuses\n}\n\n"
        ) % (spec["borrow"], obj, obj, spec["module"], pool["call"], spec["borrow"], seat)
        # The carve is the anchor, because the accessor dereferences <PRE>_CTX. Thus the accessor goes under the
        # condition that defines <PRE>_CTX. An anchor on the first entry puts the accessor outside inner gates such as
        # PROTOCORE_HAS_NET_STACK, where the storage and the macro are not.
        carve = re.search(r"^#define %s_CTX\(w\)[^\n]*\n" % PRE, c2, re.M)
        if carve:
            c2 = c2[: carve.end()] + acc + c2[carve.end() :]
        else:
            first = re.search(STATIC_ENTRY_PATTERN % spec["module"], c2, re.M)
            if not first:
                first = re.search(r"^static void \w+\(uint8_t \*(?:restrict )?work\)", c2, re.M)
            if first:
                at = outside_conditionals(c2, comment_start(c2, first.start()), spec.get("gate"))
                c2 = c2[:at] + acc + c2[at:]
        if pool["include"] not in c2:
            k = c2.index(INCLUDE_DIRECTIVE)
            c2 = c2[:k] + pool["include"] + " " + pool["why"] + "\n" + c2[k:]
        notes.append("the span accessor is where the borrow comes from")

    c2 = void_work(c2)
    if spec.get("owns_state"):
        c2 = guard_borrow(c2, PRE)

    # A `ctx` that the two rules above do not reach is a handle in a new shape. It names an identifier that the function
    # no longer has. Thus the step reports it here, before the build finds it. `<type> *ctx;` is a DECLARATION, and does
    # not use the handle. It is a member of an unrelated struct, or a local that a fixed-signature callback gets back.
    # `void *ctx;` of IfaceRow is one, and the step does not report it, because a note at each run makes the operator
    # read the notes less.
    left = sorted(
        {
            m.group(0)
            for m in re.finditer(r"(?<![\w.>-])ctx(?:->\w+)?", c2)
            if not re.match(r"ctx\s*;", c2[m.start() :]) or not re.search(r"\*\s*$", c2[: m.start()])
        }
    )
    for x in left:
        notes.append(
            "HAND: `%s` survived the handle rewrite - it is not a parameter and not an "
            "argument. Give it the borrow by hand." % x
        )

    # A stateless module's own file now passes that nominal buffer. Thus the file has to hold one.
    if not spec.get("owns_state") and re.search(r"\b%s\b" % re.escape(spec["span"]), c2):
        c2 = declare_work(c2, spec)

    if c2 != c:
        emit(cp, c2)
    notes.append("source: handle reads rewritten to the namespace and the borrow")
    return notes


# A plain vtable member: `size_t (*decode)(const char *src, uint8_t *dst, size_t dst_cap);` inside
# the namespace struct. Neither a flat declaration nor the Internal-handle shape. Thus neither of the
# other two scanners sees it.
VTABLE_ENTRY = re.compile(
    r"^[ \t]*(?P<ret>(?:const\s+)?[A-Za-z_][\w\s]*?[\s\*]*)\(\*(?:const\s+)?(?P<name>\w+)\)"
    r"\s*\((?P<params>[^;]*)\)\s*;",
    re.M,
)

# What the .c binds each member to: `.decode = b64_decode,` in the one initializer.
#
# The last separator is optional at the END of the body. The step takes the initializer as the text BETWEEN the braces.
# Thus the closing `}` is the delimiter, and it is not a part of the text that the step searches. A last binding with no
# comma after it then has no `,` and no `}` after it. Without this rule, the step drops the LAST entry of each vtable
# module, and no message shows it.
VTABLE_BIND = re.compile(r"\.(?P<entry>\w+)\s*=\s*(?P<impl>\w+)\s*(?:[,}]|$)")


def scan_vtable(hpath):
    """The spec for a module whose namespace is a plain function-pointer table.

    Base64, Json, Cbor and the DTLS trio have this shape: the members have real return types and real parameters, and
    not a handle. Thus `scan` (flat declarations) and `scan_ns` (the `struct <X>Internal *ctx` shape) both return
    nothing. The step builds the entries as the flat path builds them, with args structs and a result member for each
    return type.

    Each entry has two more names. `impl` is the static function that the .c binds to that member. `call` is the
    `<Obj>.<entry>` form that a caller uses, and the call-site pass matches it.
    """
    s = io.open(hpath, encoding="utf-8").read()
    mod = os.path.splitext(os.path.basename(hpath))[0]
    gate = find_gate(s)
    ns = re.search(NS_TYPEDEF_END_PATTERN, s)
    # The object has one of two declarations. The first is `extern <X>Ns <obj>;`, with the definition in the .c. The
    # second is the shape of rawmemcpy: `static const <X>Ns <obj> = { ... };` IN THE HEADER. Each translation unit that
    # includes that header gets a private copy. Thus the step reads both forms. If it reads only the first, such a
    # module goes to the flat scan, which sees only one non-inline prototype.
    obj = re.search(r"^\s*extern\s+(?:const\s+)?\w+Ns\s+(\w+)\s*;", s, re.M) or re.search(
        r"^\s*static\s+(?:const\s+)?\w+Ns\s+(\w+)\b", s, re.M
    )
    ns_name = ns.group(1) if ns else camel(mod) + "Ns"
    obj_name = obj.group(1) if obj else camel(mod)
    cpath = hpath[:-1] + "c"
    csrc = io.open(cpath, encoding="utf-8").read() if os.path.exists(cpath) else ""

    # The namespace's own doc block documents its members as `@var <X>Ns::<name> <text>`, so that is
    # where an entry's brief comes from and not a comment above the member.
    var_doc = {}
    for m in re.finditer(r"@var\s+%s::(\w+)\s+([^\n]*)" % re.escape(ns_name), s):
        var_doc[m.group(1)] = one_line(re.sub(r"\s+", " ", m.group(2)).strip(), 110)

    # The members, in the order of the struct, because a POSITIONAL initializer binds by that order. The step collects
    # them before it reads the initializer. Thus it can pair the two forms.
    mask = code_mask(s)
    members = [m for m in VTABLE_ENTRY.finditer(s) if mask[m.start()] and m.group("ret").strip()]

    # What the .c binds. Thus an entry knows which static function is its implementation. The tree's
    # convention is a designated initializer, but base64's predates it and binds by position.
    bind = {}
    # The initializer is beside the definition. Thus the step looks for it in the .c AND in the header. A `static const
    # <X>Ns <obj> = {...}` header table binds its members in the header. A search of the .c only then returns no
    # bindings.
    init = re.search(TABLE_INITIALIZER_PATTERN % (re.escape(ns_name), re.escape(obj_name)), csrc, re.S) or re.search(
        TABLE_INITIALIZER_PATTERN % (re.escape(ns_name), re.escape(obj_name)), s, re.S
    )
    if init:
        body = init.group(1)
        if "." in body and VTABLE_BIND.search(body):
            for m in VTABLE_BIND.finditer(body):
                bind[m.group("entry")] = m.group("impl")
        else:
            names = [x.strip() for x in body.split(",") if x.strip()]
            for mem, impl in zip(members, names):
                if re.match(r"^\w+$", impl):
                    bind[mem.group("name")] = impl

    entries, notes = [], []
    for m in members:
        name = m.group("name")
        ret = re.sub(r"\s+", " ", m.group("ret")).strip()
        if name not in bind:
            continue  # a callback typedef, or a member the initializer does not bind
        result = RESULT.get(ret, "value")
        if ret not in RESULT and ret.endswith("*"):
            result = "ptr"
        rtype = "embed_bool" if result == "ok" else ret
        params = parse_params(m.group("params"))
        entries.append(
            {
                "result_type": rtype,
                "flat": bind[name],
                "impl": bind[name],
                "call": "%s.%s" % (obj_name, name),
                "entry": name,
                "ret": ret,
                "result": result,
                "brief": var_doc.get(name, ""),
                "returns": "",
                "params": params,
            }
        )
    name = snake(obj_name)
    moved, held = classify_includes(s)
    return {
        "from": "vtable",
        "macros": module_macros(s, re.search(IFNDEF_PATTERN, s).group(1) if re.search(IFNDEF_PATTERN, s) else ""),
        "types": module_types(s),
        "inlines": module_inlines(s),
        "externs": module_externs(s, ns_name),
        "moved_includes": moved,
        "held_includes": held,
        "module": name,
        "ns": ns_name,
        "object": obj_name,
        "gate": gate,
        "header": os.path.relpath(hpath, R).replace("\\", "/"),
        "source": os.path.relpath(hpath, R).replace("\\", "/")[:-1] + "c",
        "borrow": PROTOCORE_BORROW_FORMAT % name.upper(),
        "pool": "secure",
        "suites": find_suites(hpath, mod),
        "owns_state": bool(find_context(csrc)),
        "span": WORK_NAME_FORMAT % name,
        "brief": first_sentence(doc_tags(doc_above(s, s.find(IFNDEF)))[0]),
        "entries": resolve_result_collisions(entries, notes),
        "notes": notes,
    }


def scan(hpath):
    s = io.open(hpath, encoding="utf-8").read()
    mod = os.path.splitext(os.path.basename(hpath))[0]
    # PROTOCORE_ENABLE_<X> is the only form of a gate. The gen_modules.py script matches PROTOCORE_ENABLE_\w+ when it
    # reads the gate of a module from its source. A gate of another form is not visible to CMake, and the module then
    # compiles into each target. Each caller declares its own dependency, and an #error enforces it.
    gate = find_gate(s)
    entries = []
    for m in iter_decls(s):
        ret = re.sub(r"\s+", " ", m.group("ret")).strip()
        name = m.group("name")
        if name.startswith(("PROTOCORE_", "_")):
            continue
        if m.group("ret").strip().startswith("typedef") or "(*" in m.group(0):
            continue  # a function-pointer typedef declares a shape, not an entry
        result = RESULT.get(ret, "value")
        if ret not in RESULT and ret.endswith("*"):
            result = "ptr"
        # The TYPE of the member is the return type as it is. A size_t in an int member makes a count narrow, and an
        # enum in a uint16_t member loses its name.
        rtype = "embed_bool" if result == "ok" else ret
        brief, pdoc, rdoc = doc_tags(doc_above(s, m.start()))
        params = parse_params(m.group("params"))
        for p in params:
            p["doc"] = one_line(pdoc.get(p["name"], ""))
        entries.append(
            {
                "result_type": rtype,
                "flat": name,
                "entry": re.sub(r"^(protocore_)?%s_?" % mod, "", name) or name,
                "ret": ret,
                "result": result,
                "brief": one_line(brief, 110),
                "returns": one_line(rdoc, 110),
                "params": params,
            }
        )
    moved, held = classify_includes(s)
    suites = find_suites(hpath, mod)
    # A module with no file-static context holds nothing between calls. Thus it carves no borrow, states none, and needs
    # no span accessor, and tls_policy is the shape. The step reads this from the .c, and does not choose it: the state
    # is there, or it is not.
    collide_notes = []
    cpath = hpath[:-1] + "c"
    csrc = io.open(cpath, encoding="utf-8").read() if os.path.exists(cpath) else ""
    return {
        "macros": module_macros(s, re.search(IFNDEF_PATTERN, s).group(1) if re.search(IFNDEF_PATTERN, s) else ""),
        "types": module_types(s),
        "inlines": module_inlines(s),
        "externs": module_externs(s, camel(mod) + "Ns"),
        "suites": suites,
        "moved_includes": moved,
        "module": mod,
        "ns": camel(mod) + "Ns",
        "object": camel(mod),
        "gate": gate,
        "header": os.path.relpath(hpath, R).replace("\\", "/"),
        "source": os.path.relpath(hpath, R).replace("\\", "/")[:-1] + "c",
        "borrow": PROTOCORE_BORROW_FORMAT % mod.upper(),
        "pool": "secure",
        "held_includes": held,
        "owns_state": bool(find_context(csrc)),
        "brief": first_sentence(doc_tags(doc_above(s, s.find(IFNDEF)))[0]),
        "entries": resolve_result_collisions(entries, collide_notes),
    }


def args_brief(e):
    """What an entry's args struct holds, named from the parameters the module already documented."""
    if len(e["params"]) == 1 and e["params"][0].get("doc"):
        return one_line("The " + e["params"][0]["doc"], 74)
    return one_line("What %s takes: %s" % (e["entry"], ", ".join(p["name"] for p in e["params"])), 60)


RESULT_DOC = {
    "ok": "a call's true/false outcome",
    "n": "the count a call reports",
    "ms": "the milliseconds a call reports",
    "text": "the string a call reports",
    "value": "the value a call reports",
    "ptr": "the pointer a call reports",
}


def ns_doc(spec, args_types, results):
    """The namespace's own doc block: the usage snippet, a @var per member, and the borrow note.

    Each line here is the published prose of the module, which the step moves and does not make up. A @brief becomes the
    @var of the entry, a @param becomes that of the args member, and a @return becomes that of the result member. Each
    item that the module did not document stays with no document, and the step does not make one.
    """
    obj, ns = spec["object"], spec["ns"]
    first = spec["entries"][0] if spec["entries"] else None
    out = ["/**", BRIEF_FORMAT % sentence(spec.get("brief"), obj), " *"]
    out.append(" * A caller sets the members a call takes, invokes it through ::%s with the bytes it runs" % obj)
    out.append(" * out of, and reads the outcome off the same handle.")
    if first:
        out.append(" *")
        for p in first["params"]:
            out.append(" *   %s.%s_args.%s = ...;" % (obj, first["entry"], p["name"]))
        out.append(" *   %s.%s(work);" % (obj, first["entry"]))
        if first["result"]:
            out.append(" *   // %s.%s is what the call reports" % (obj, first["result"]))
    out.append(" *")
    for e, an in args_types:
        out.append(" * @var %s::%s_args  %s" % (ns, e["entry"], lead_lower(args_brief(e).rstrip("."))))
    for r in ["ok"] + [x for x in results if x != "ok"]:
        doc = next((x.get("returns") for x in spec["entries"] if x["result"] == r and x.get("returns")), "")
        out.append(
            " * @var %s::%s  %s" % (ns, r, lead_lower(one_line(doc, 68)) or RESULT_DOC.get(r, "what a call reports"))
        )
    for e in spec["entries"]:
        out.append(" * @var %s::%s  %s" % (ns, e["entry"], lead_lower(one_line(e.get("brief") or e["entry"], 68))))
    out.append(" *")
    if spec.get("owns_state", True):
        out.extend(
            [
                " * @c work is %s bytes the CALLER took, at an address it knows. It arrives" % spec["borrow"],
                " * is not held past the call, so nothing here aliases it. How those bytes are",
                " * carved is this module's and is never named here.",
            ]
        )
    else:
        out.extend(
            [
                " * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing",
                " * between calls, so there is no state to keep and nothing to wipe. The parameter is there so",
                " * a caller drives every namespace the same way.",
            ]
        )
    out.append(" */")
    return out


def require_gate(spec):
    """Refuse a spec with no enable gate and not writing `#if` with nothing after it.

    The step reads the gate from the header. Thus an empty gate means that the pattern did not match the gate of this
    module, or that the module has no gate. A guess gives a header that cannot preprocess. A stop here is a better
    answer.
    """
    if not spec.get("gate"):
        raise SystemExit(
            "spec has no gate: the header's `#if PROTOCORE_ENABLE_<MOD>` was not recognized.\n"
            '  State it in the spec as "gate": "PROTOCORE_ENABLE_<MOD>" and run gen again.'
        )


def dropped_names(spec, original, regenerated):
    """Names the old header defined that the new one does not, other than the entries it converted.

    The tool makes a new header from the parts that it knows. Thus a part that it does not know goes out of the header,
    and it is not rewritten. The step reports each such part by name. Thus the operator sees it here, and not at a link
    error.
    """
    flat = {e["flat"] for e in spec["entries"]}
    # A #define, a function, or an extern OBJECT: `extern const char NTS_EXPORTER_LABEL[];` is
    # none of the first two. Thus it went out of nts.h unseen.
    defined = re.compile(
        r"^(?:#[ \t]*define[ \t]+(\w+)"
        r"|extern[^;()=]*?\b(\w+)\s*(?:\[[^\]]*\])?\s*;"
        r"|.*?\b(\w+)\s*\([^;]*\)\s*(?:\{|;))",
        re.M,
    )
    out = []
    for m in defined.finditer(strip_comments(original)):
        name = m.group(1) or m.group(2) or m.group(3)
        if not name or name in flat or name in out:
            continue
        if not re.search(WHOLE_WORD_PATTERN % re.escape(name), regenerated):
            out.append(name)
    return out


def gutted_macros(original, regenerated):
    """Macros that had a body in the old header and have none in the new one.

    dropped_names checks only that a NAME stays. Thus a macro with only its first line passes it, because the name is
    there and the body is not. `#define X` with nothing after it expands to nothing at each call site. That is a syntax
    error where the call site wants a value, and no message where it wants a flag.
    """

    def bodies(s):
        out = {}
        for m in MACRO.finditer(strip_comments(s)):
            body = m.group(0)[m.end(1) - m.start(0) :]
            out[m.group(1)] = body.replace("\\\n", " ").strip()
        return out

    old, new = bodies(original), bodies(regenerated)
    return [k for k, v in old.items() if v and k in new and not new[k]]


TAG_DECL = re.compile(r"^[ \t]*(struct|union|enum)[ \t]+(\w+)[ \t]*;", re.M)


def dropped_tag_decls(original, regenerated):
    """Tags that the old header declared, and that the new one uses with no declaration.

    `struct ProtoHandler;` is not a #define and not a function. Thus dropped_names does not see it. The tag is still in
    the new header, as the type of the pointer member. There it has member scope, and not file scope. modbus.h has one
    for the Layer 5 dispatch record.
    """
    have = {m.group(2) for m in TAG_DECL.finditer(strip_comments(regenerated))}
    out = []
    for m in TAG_DECL.finditer(strip_comments(original)):
        tag = m.group(2)
        if tag in have or tag in out:
            continue
        if re.search(r"\b%s\s+%s\b" % (m.group(1), re.escape(tag)), regenerated):
            out.append(tag)
    return out


def strip_comments(s):
    """The text with comments blanked. Thus a name mentioned only in prose does not count as defined."""
    mask = code_mask(s)
    return "".join(c if mask[i] or c == "\n" else " " for i, c in enumerate(s))


def gen_header(spec, original):
    """Rebuild the header: keep its file comment, replace everything inside the gate."""
    obj, ns = spec["object"], spec["ns"]
    lines = []
    for mdef in spec.get("macros", []):
        lines.append(mdef)
        lines.append("")
    for t in spec.get("types", []):
        if t not in spec.get("drop_types", []):
            lines.append(t)
            lines.append("")
    for t in spec.get("inlines", []):
        lines.append(t)
        lines.append("")
    for t in spec.get("externs", []):
        lines.append(t)
        lines.append("")
    for t in foreign_types(spec):
        # A typedef cannot have a forward declaration. Thus its own header comes in, and only a struct tag takes the
        # declaration.
        where = defining_header(t)
        if where:
            lines.append('#include "%s" // %s: the type a parameter points at' % (where, t))
        else:
            lines.append("/** @brief %s, as the caller already knows it. */" % t)
            lines.append("struct %s;" % t)
        lines.append("")
    args_types = []
    for e in spec["entries"]:
        if not e["params"]:
            continue
        an = "%s%sArgs" % (obj, camel(e["entry"]))
        args_types.append((e, an))
        lines.extend(["/** @brief %s */" % sentence(args_brief(e), "What %s takes" % e["entry"]), TYPEDEF_STRUCT, "{"])
        fw = foreign_types(spec)
        for p in e["params"]:
            t = p["type"]
            base = t.replace("const", " ").replace("*", " ").strip()
            # Only where the declaration above is a struct tag. Where the type comes in by an include, its form is
            # already correct, and `struct` before it names a different type.
            if base in fw and not defining_header(base):
                t = t.replace(base, STRUCT_KEYWORD + base)
            # The array declarator of a parameter is a pointer: `uint8_t out[2]` is `uint8_t *out`. The bound on a
            # struct member makes a real array, which cannot take an assignment. Then each call site fails to compile.
            # Thus the bound goes in the comment.
            t = re.sub(r"\s+", " ", t).strip()
            bound = " %s bytes." % p["arr"].strip("[]") if p["arr"] and p["arr"].strip("[]") else ""
            if p["arr"]:
                t = t if t.endswith("*") else t + " *"
            doc = " ///< %s" % (p["doc"] + bound if p.get("doc") else bound.strip()) if (p.get("doc") or bound) else ""
            lines.append("    %s%s;%s" % (t if t.endswith("*") else t + " ", p["name"], doc))
        lines.append(TYPEDEF_END_FORMAT % an)
        lines.append("")

    results = []
    for e in spec["entries"]:
        if e["result"] and e["result"] not in results:
            results.append(e["result"])

    body = [""] + ns_doc(spec, args_types, results)
    body += [TYPEDEF_STRUCT, "{"]
    for e, an in args_types:
        body.append("    %s %s_args;" % (an, e["entry"]))
    body.append("")
    body.append("    embed_bool ok;")
    for r in results:
        if r != "ok":
            t = next((x.get("result_type", "int") for x in spec["entries"] if x["result"] == r), "int")
            body.append("    %s %s;" % (t, r))
    body.append("")
    for e in spec["entries"]:
        body.append(TABLE_MEMBER_FORMAT % e["entry"])
    body.append(TYPEDEF_END_FORMAT % ns)
    body.append("")
    body.append("/** @brief The one symbol this module exports. */")
    body.append("extern %s %s;" % (ns, obj))
    if spec.get("owns_state", True) and spec.get("span"):
        body.append("")
        body.append("/**")
        body.append(" * @brief The %s bytes this module's state lives in." % spec["borrow"])
        body.append(" *")
        body.append(" * Stated beside the namespace rather than on it: an entry takes a borrow, and this is where")
        body.append(" * that borrow comes from. Taken once from the end of the pool, which no mark and no release")
        body.append(" * walks, so the state lasts the life of the program.")
        body.append(" *")
        body.append(" * @return the span, or NULL while the pool was short - which every entry refuses.")
        body.append(" */")
        body.append("uint8_t *%s;" % spec["span"].replace("()", "(void)"))

    if spec.get("owns_state", True):
        note = (
            "// %s, the bytes of this module, is in protocore_config.h, which adds it to its arena.\n"
            "// A caller takes them once, and passes the pointer to every call. This module alone sets\n"
            "// their layout, and this file never names it.\n\n" % spec["borrow"]
        )
    else:
        note = (
            "// This module keeps nothing between calls. Thus it takes no borrow, and states none. An entry\n"
            "// still takes one, and never reads it. Thus every namespace in the tree has the same call\n"
            "// form.\n\n"
        )

    i = original.find(IFNDEF)
    head = original[:i] if i != -1 else original.split("*/")[0] + "*/\n\n"
    g = re.search(r"#ifndef (\w+)\n#define \1", original)
    guard = g.group(1) if g else "PROTOCORE_%s_H" % spec["module"].upper()
    return (
        head
        + "#ifndef %s\n#define %s\n\n" % (guard, guard)
        + CONFIG_INCLUDE_LINE
        # An include a kept type needs by value: the header cannot declare that type without it.
        + "".join(
            "#include %s // the complete type a public struct below holds by value\n" % h
            for h in spec.get("held_includes", [])
        )
        + "\n"
        + "#if %s\n\n" % spec["gate"]
        + DECLS_OPEN
        + note
        + "\n".join(lines)
        + "\n".join(body)
        + "\n\nEMBED_END_DECLS\n\n#endif // %s\n\n#endif // %s\n" % (spec["gate"], guard)
    )


# The count of rewrites that one file can take before the pass stops as a pass that does not end. The largest real count
# in this tree is 57, for json.c.
REWRITE_CAP = 2000


def already_converted(args, span):
    """True when this call is the `<Obj>.<entry>(<span>)` a prior pass of this loop wrote.

    The match of a vtable module uses the same form that the conversion writes. Each rewrite starts the scan again from
    the top of the file. Thus an entry with one parameter comes back again with one argument. Without this rule, the
    step stages it again and again, and the pass does not end.
    """
    return len(args) == 1 and args[0].strip() == span.strip()


def rewrite_calls(spec, roots=("src", "test", "examples", "ports", "include")):
    """Every call to a flat name becomes staging + entry + the result member.

    A caller already calls a vtable module through its namespace, as in `Base64.decode(a, b, c)`. Thus a caller writes
    `<Obj>.<entry>`, and not the flat name that the .c defines. The entry states that form as `call`, and the pattern
    matches it. The pattern has no lookbehind for `x.name(` here, because the dot IS the call.
    """
    obj = spec["object"]
    vtable = spec.get("from") == "vtable"
    byname = {k: e for e in spec["entries"] for k in [e.get("call") if vtable else e.get("flat")] if k}
    lead = "" if vtable else r"(?<![\w.>])"
    total, skipped = 0, []
    # No flat names to look for means no call sites to rewrite. Guarded and not assumed:
    # "|".join over an empty set is the EMPTY STRING. Thus the alternation becomes `()`, which matches
    # at every `(` in every file under every root, and the lookup below raises KeyError on ''. A
    # module already on the Ns shape scans to zero entries and hits exactly that.
    if not byname:
        return total, skipped
    pat = re.compile(r"%s(%s)\s*\(" % (lead, "|".join(re.escape(k) for k in byname)))
    for root in roots:
        for dp, _, fns in os.walk(os.path.join(R, root)):
            if ".pio" in dp:
                continue
            for fn in sorted(fns):
                if not fn.endswith((".c", ".h")):
                    continue
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, R).replace("\\", "/")
                if rel in (spec["header"], spec["source"]):
                    continue
                s = io.open(p, encoding="utf-8", errors="replace").read()
                if not pat.search(s):
                    continue
                at, n, before = 0, 0, len(skipped)
                mask = code_mask(s)
                while True:
                    m = pat.search(s, at)
                    if not m:
                        break
                    if not mask[m.start()]:
                        at = m.end()  # named inside a comment or a literal: prose, not a call
                        continue
                    e = byname[m.group(1)]
                    end = N.close_paren(s, m.end())
                    # A `)` with `{` after it is a DEFINITION, and not a call. A module whose entry has its definition
                    # in a sibling .c has one here. A rewrite of it makes staging lines from the parameter list, and
                    # leaves the body with no signature.
                    if re.match(OPEN_BRACE_PATTERN, s[end:]):
                        skipped.append(
                            (rel, s[: m.start()].count("\n") + 1, "definition, not a call - convert it by hand")
                        )
                        at = m.end()
                        continue
                    a = N.split_args(s[m.end() : end - 1])
                    if already_converted(a, spec["span"]):
                        at = m.end()
                        continue
                    if len(a) != len(e["params"]):
                        at = m.end()
                        continue
                    staging = [
                        "%s.%s_args.%s = %s;" % (obj, e["entry"], p_["name"], v) for p_, v in zip(e["params"], a)
                    ]
                    staging.append("%s.%s(%s);" % (obj, e["entry"], spec["span"]))
                    value = "%s.%s" % (obj, e["result"] or "ok")
                    try:
                        s = N.rewrite(s, m.start(), end, staging, value, pat, mask)
                        mask = code_mask(s)
                        n += 1
                        at = 0
                        if n > REWRITE_CAP:
                            raise SystemExit(
                                "rewrite_calls: %s took %d rewrites of %s, past the %d cap.\n"
                                "  A pass that keeps matching what it just wrote does not terminate;"
                                " the file was NOT written." % (rel, n, m.group(1), REWRITE_CAP)
                            )
                    except ValueError as ex:
                        skipped.append((rel, s[: m.start()].count("\n") + 1, str(ex)))
                        at = m.end()
                # A file that has only skipped call sites still gets the include and the borrow. The hand conversion
                # that those skips need names both. A benchmark with all of its calls inside DBENCH_OP is such a file.
                if n or len(skipped) > before:
                    for inc in spec.get("moved_includes", []):
                        if inc not in s:
                            k = s.index(INCLUDE_DIRECTIVE)
                            s = s[:k] + INCLUDE_LINE_FORMAT % inc + s[k:]
                    s = declare_work(s, spec)
                    print("   %-72s %d%s" % (rel, n, "" if n else "  (all skipped; borrow declared)"))
                    emit(p, s)
                    total += n
    return total, skipped


# A function definition at file scope: a signature that ends in `)`, with the brace on the next line. clang-format gives
# this tree that shape.
FUNC_DEF_LINE = re.compile(r"^(?=[A-Za-z_])", re.M)
FUNC_DEF_HEAD = re.compile(r"[A-Za-z_][^;{}#(]*\(")
FUNC_DEF_REST = re.compile(r"[^;{}]*")


def func_defs(s):
    """(start, signature) of each function definition of s, in order.

    The signature opens a line on a letter or `_`, holds no `#` before its first `(`, and ends in `)`. Only space
    and one line break come between it and the `{` that opens the body.
    """
    found, at = [], 0
    for line in FUNC_DEF_LINE.finditer(s):
        start = line.start()
        head = FUNC_DEF_HEAD.match(s, start) if start >= at else None
        rest = FUNC_DEF_REST.match(s, head.end()) if head else None
        if not rest or rest.end() == len(s) or s[rest.end()] != "{" or not rest.group(0).endswith("\n"):
            continue
        sig_end = rest.group(0)[:-1].removesuffix("\r").rstrip(" \t")
        if sig_end.endswith(")"):
            found.append((start, s[start : head.end()] + sig_end))
            at = rest.end() + 1
    return found


def takes_work(s, pos):
    """Has the function that holds @p pos a `work` parameter of its own.

    Inside the .c of the module, an ENTRY has one, and a private helper does not. A helper with no `work` that gets
    `work` names an undeclared identifier. send_error_close, the route matcher and the poll helper of http.c are three
    such helpers.
    """
    sig = None
    for start, found in func_defs(s):
        if start > pos:
            break
        sig = found
    return bool(sig) and bool(re.search(r"\bwork\s*[,)]", sig))


def above_capability_split(s, pos):
    """Where the span accessor goes: inside the module's gate, but above any capability arm.

    A two-arm module carves its context in ONE arm. Thus the first entry definition, which the accessor goes before by
    default, is inside that arm. An accessor there is not in the other arm. Then the link fails on the arm that the env
    builds.

    The outermost open `#if` at @p pos is the gate of the module, and the accessor goes under it. The next `#if` in is a
    capability split, and the accessor goes above it.
    """
    open_ifs = []
    for m in re.finditer(r"^[ \t]*#[ \t]*(if\w*|endif)\b[^\n]*\n", s[:pos], re.M):
        if m.group(1).startswith("if"):
            open_ifs.append(m.start())
        elif open_ifs:
            open_ifs.pop()
    return open_ifs[1] if len(open_ifs) > 1 else pos


def rewrite_ns_calls(spec, roots=("src", "test", "examples", "ports", "include")):
    """`X.entry(X.internal)` becomes `X.entry(work)` at each place that drives the object.

    The operands are already on the namespace. Thus the step hoists nothing, and it refuses nothing for order, because
    this is a swap of the handle and not a new call. The step cannot decide WHICH borrow a caller outside the module
    holds. Thus it reports a file that has none, and it does not guess.
    """
    obj = spec["object"]
    entries = {e["entry"] for e in spec["entries"]}
    # ONLY this object, by its name, or an alias that the spec states for it. A child handle is real, and
    # `Physical.radio->ps_set(Physical.radio->internal)` is the same call. But the text does not show which expression
    # holds THIS object. A pattern that matches each expression also changes each OTHER namespace in the files of the
    # pass.
    holders = [re.escape(obj)] + [re.escape(a) for a in spec.get("aliases", [])]
    call = re.compile(r"(?<![\w.])(%s)(\.|->)(\w+)\(\s*\1\2internal\s*\)" % "|".join(holders))
    span = SPAN_CALL_FORMAT % spec["module"]
    total, skipped = 0, []
    for root in roots:
        for dp, _d, fns in os.walk(os.path.join(R, root)):
            if ".pio" in dp:
                continue
            for fn in sorted(fns):
                if not fn.endswith((".c", ".h")):
                    continue
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, R).replace("\\", "/")
                s = io.open(p, encoding="utf-8", errors="replace").read()
                if not call.search(s):
                    continue
                mask = code_mask(s)
                own = rel == spec["source"]
                out, n, at = [], 0, 0
                for m in call.finditer(s):
                    if not mask[m.start()] or m.group(3) not in entries:
                        continue
                    # ONLY inside the .c of the module is the `work` in scope the borrow of THIS module. In each other
                    # file, that `work` is of the module that compiles there. When a call passes it on, the callee
                    # carves its context from the bytes of another module.
                    if own and takes_work(s, m.start()):
                        arg = "work"
                    elif spec.get("owns_state"):
                        arg = span
                    else:
                        # Holds nothing. Thus there is no span to hand out: the caller declares the
                        # nominal borrow every entry takes and never reads.
                        arg = spec["span"]
                    out.append(s[at : m.start()] + "%s%s%s(%s)" % (m.group(1), m.group(2), m.group(3), arg))
                    at = m.end()
                    n += 1
                if n:
                    s = "".join(out) + s[at:]
                    if not spec.get("owns_state") and not own:
                        s = declare_work(s, spec)
                    emit(p, s)
                    print("   %-72s %d" % (rel, n))
                    total += n
    return total, skipped


def declare_work(s, spec):
    """A stateless module's callers hold the borrow themselves. Thus give the file one to pass.

    The module does not read it, and it is there so that a caller drives each namespace in the same way. Thus the size
    is nominal, and one for each file is sufficient.
    """
    if spec.get("owns_state", True):
        return s
    name = spec["span"]
    if not re.match(r"^\w+$", name) or re.search(r"\b%s\s*\[" % re.escape(name), s):
        return s
    decl = "static uint8_t %s[16]; // the borrow an entry takes; %s never reads it\n\n" % (name, spec["object"])
    k = work_decl_at(s, spec["object"])
    return s[:k] + decl + s[k:]


def work_decl_at(s, obj):
    """Where the nominal borrow goes: with the calls that pass it, never outside their arm.

    The calls are inside the gate of the CONSUMING file: wamp.c gets to Json only under `#if PROTOCORE_ENABLE_WAMP`.
    Thus a declaration above that gate is 16 bytes of BSS in each build with the capability off. It must also not go to
    the other side. Beside an include under an INNER `#if CAP`, it goes out when that capability is off. Then each call
    site names an identifier that is not there. Thus it goes in the outermost conditional around the first call, after
    the last include inside it.
    """
    mask = code_mask(s)
    first = None
    for m in re.finditer(r"(?<![\w.>])%s\s*\." % re.escape(obj), s):
        if mask[m.start()]:
            first = m.start()
            break

    # The conditionals still open where that call sits, outermost first.
    open_ifs, stack = [], []
    for m in re.finditer(r"^[ \t]*#\s*(if\w*|endif)\b[^\n]*\n", s, re.M):
        if first is not None and m.start() >= first:
            break
        if m.group(1).startswith("if"):
            stack.append(m)
        elif stack:
            stack.pop()
    open_ifs = stack

    start = open_ifs[0].end() if open_ifs else 0
    stop = first if first is not None else len(s)
    depth, last = 0, None
    for m in re.finditer(r"^[ \t]*#\s*(if\w*|else|elif|endif|include)\b[^\n]*\n", s[start:stop], re.M):
        kind = m.group(1)
        if kind.startswith("if"):
            depth += 1
        elif kind == "endif":
            depth = max(0, depth - 1)
        elif kind == "include" and depth == 0:
            last = m
    k = start + last.end() if last else start
    while s[k : k + 1] == "\n":
        k += 1
    return k


def comment_run_start(s, end):
    """Where the run of `//` comment lines that ends just before end starts. end itself when no such line is there."""
    pos = end
    while pos > 0 and s[pos - 1] == "\n":
        line_at = s.rfind("\n", 0, pos - 1) + 1
        if not s[line_at : pos - 1].lstrip(" \t").startswith("//"):
            break
        pos = line_at
    return pos


def drop_flat_protos(s, flats):
    """Forward declarations of the flat names this conversion renamed, and the comment over them.

    A file that calls an entry above its definition has `static <ret> <flat>(<params>);` near the top. The definition
    below it becomes `static void <mod>_<entry>(uint8_t *work)`. Thus the old line declares a function that is no longer
    there, and describes a rule that no longer applies. The step drops a whole block only when each declaration in it is
    one of these.
    """
    if not flats:
        return s
    run = re.compile(
        r"^(?:[ \t]*static\s[^;{]*?\b(?:%s)\s*\([^;{]*\);[ \t]*\n)+" % "|".join(re.escape(f) for f in flats), re.M
    )
    after = re.compile(r"[ \t]*static\s[^;{]*\);[ \t]*$", re.M)
    out, at = [], 0
    for m in run.finditer(s):
        if m.start() < at:
            continue
        start, end = m.start(), m.end()
        # The comment that starts the run goes with it. But if a declaration that this pass did not rename comes after
        # it, the comment stays, because that declaration still needs it.
        lead = comment_run_start(s, start)
        if lead < start and not after.match(s, end):
            start = lead
        out.append(s[at:start])
        at = end
        while s[at : at + 1] == "\n":
            at += 1
    return "".join(out) + s[at:] if out else s


def drop_self_assign(s, obj):
    """Take out `Obj.x = Obj.x;`, and move a comment at the end of it onto the call above it."""
    s = re.sub(
        r"(?m)^([ \t]*\w+\(work\);)[ \t]*\r?\n[ \t]*%s\.(\w+) = %s\.\2;[ \t]*(//[^\n]*?)[ \t]*\r?\n"
        % (re.escape(obj), re.escape(obj)),
        lambda m: "%s %s\n" % (m.group(1), m.group(3)),
        s,
    )
    return re.sub(r"(?m)^[ \t]*%s\.(\w+) = %s\.\1;[ \t]*\r?\n" % (re.escape(obj), re.escape(obj)), "", s)


def enclosing_has_work(s, pos):
    """True when the function the call at pos sits in takes a `work` parameter.

    An entry takes the borrow. Thus a self-call inside an entry passes it directly on. A private helper of the module
    does not take it. There, `helper(work)` names an identifier with no declaration. The three telegram parsers of
    profibus have that shape.
    """
    prev = s.rfind("\n}", 0, pos)  # a definition ends at a brace in column 1
    head = s[prev + 2 : pos] if prev >= 0 else s[:pos]
    m = None
    for m in re.finditer(r"^\w[\w \t\*]*\s\*?\w+\s*\(([^;{)]*)\)\s*\{", head, re.M):
        pass  # the last one that opened is the one this call is inside
    return bool(m) and "work" in m.group(1)


def trailing_return_note(body):
    """(where the line break before it is, its comment) when the last line of body that holds more than space is
    `return; // comment`. None when it is not."""
    text = body.rstrip()
    brk = text.rfind("\n")
    line = text[brk + 1 :].lstrip(" \t") if brk >= 0 else ""
    comment = line[len("return;") :].lstrip(" \t") if line.startswith("return;") else ""
    return (brk, comment) if comment.startswith("//") else None


def land_returns(body, obj, result):
    """`return X;` becomes the result member assigned, then a bare `return;` at the original indentation. The one at the
    very end of the body goes, because the end of a void entry also returns. A comment it carried describes the value.
    Thus it rides up onto the assignment.

    Only a `return` that is CODE. Prose in a comment can say "the last one to return is the rightmost", and a rewrite
    there puts an assignment into a sentence. The step finds the keyword and its semicolon separately, both at code
    positions. A match up to the first `;` lets a `return` in a comment take the real statement after it. That statement
    then stays with no conversion."""
    bmask = code_mask(body)
    spans = []
    for mm in re.finditer(r"\breturn\b", body):
        if not bmask[mm.start()]:
            continue
        j = mm.end()
        while j < len(body) and not (body[j] == ";" and bmask[j]):
            j += 1
        value = body[mm.end() : j].strip()
        # A comment after the `;` describes the value. Thus it goes with the value onto the assignment. It does not stay
        # on a bare `return;` that says nothing.
        tail = re.match(r"[ \t]*(//(?:[^\n]*\S)?)[ \t]*(?=\n)", body[j + 1 :])
        if j < len(body) and value:
            spans.append((mm.start(), j + 1 + (tail.end() if tail else 0), value, tail.group(1) if tail else ""))
    for a, b, value, note in reversed(spans):
        indent = re.match(r"[ \t]*", body[body.rfind("\n", 0, a) + 1 :]).group(0)
        lead = "%s.%s = %s;%s" % (obj, result, value, " " + note if note else "")
        body = body[:a] + "%s\n%sreturn;" % (lead, indent) + body[b:]
    note = trailing_return_note(body)
    if note:
        body = body[: note[0]].rstrip() + " " + note[1] + "\n"
    return re.sub(r"\n[ \t]*return;\s*$", "\n", body)


def drop_empty_else(text):
    """Drop an #else whose branch the conversion emptied.

    A two-arm module states its Internal instance one time in each arm. Thus, when the step deletes both, an #else with
    nothing under it stays. The branch must hold only whitespace. That keeps the pattern off a branch that still writes
    code.
    """
    return re.sub(r"^#else[ \t]*(?://[^\n]*)?\r?\n(?:[ \t]*\r?\n)*(?=#endif)", "", text, flags=re.M)


def drop_void_work(s):
    """`(void)work;` says that the entry does not use the borrow. The funnel gives `work` to each entry that reads the
    context. Thus the cast comes out of each entry where it is no longer true. A mention inside a comment does not
    count. A cast that stays by error is safe. A cast that goes from an entry that does not use `work` makes the
    compiler warn of an unused parameter."""
    mask = code_mask(s)
    cuts = []
    for m in re.finditer(r"\n\{\n[ \t]*\(void\)work;\n", s):
        if not mask[m.start() + 1]:
            continue
        i, depth = m.start() + 2, 1
        while i < len(s) and depth:
            if mask[i]:
                if s[i] == "{":
                    depth += 1
                elif s[i] == "}":
                    depth -= 1
            i += 1
        body, at = s[m.end() : i - 1], m.end()
        if any(mask[at + x.start()] for x in re.finditer(r"\bwork\b", body)):
            cuts.append((m.start() + 3, m.end()))
    for a, b in reversed(cuts):
        s = s[:a] + s[b:]
    return s


def restructure_source(spec):
    """Turn each flat definition into an entry over the borrow, and append the Ns definition.

    Refuses and reports each change that it cannot do correctly, and does not guess. Such a change is a definition with
    no match, or a `return` whose value has no result member.
    """
    obj, ns = spec["object"], spec["ns"]
    p = os.path.join(R, spec["source"].replace("/", os.sep))
    s = io.open(p, encoding="utf-8").read()
    # what the header used to include, the .c now includes itself
    for inc in spec.get("moved_includes", []):
        if inc not in s:
            k = s.index(INCLUDE_DIRECTIVE)
            s = s[:k] + INCLUDE_LINE_FORMAT % inc + s[k:]
    mask = code_mask(s)
    notes = []
    for e in spec["entries"]:
        gap = r"\s*" if e["ret"].rstrip().endswith("*") else r"\s+"
        # `static` is optional. The definitions of a flat module are its public API, and they have no `static`. The
        # definitions of a vtable module are private, because it exports only the namespace. Thus each of them is
        # static, and a pattern that needs no `static` finds nothing there.
        sig = re.compile(
            r"^(?:static\s+)?%s%s%s\s*\((?P<params>[^;{]*)\)\s*\{" % (re.escape(e["ret"]), gap, re.escape(e["flat"])),
            re.M,
        )
        # EACH definition, and not only the first. A capability and its complement are two arms of one entry, and only
        # one of them compiles in a build. A conversion of the first only leaves the other arm with the flat name. The
        # initializer then names a static that the other arm does not have. The two statics have the same name, because
        # only one arm compiles.
        done = 0
        while True:
            m = next((x for x in sig.finditer(s) if mask[x.start()]), None)
            if not m:
                break
            # the body runs to its matching brace
            i, depth = m.end(), 1
            while i < len(s) and depth:
                if not mask[i]:
                    i += 1  # inside a comment or a literal: not syntax
                    continue
                c = s[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                i += 1
            body = s[m.end() : i - 1]

            # each parameter becomes a read from the args member. Thus the body below does not change
            defp = parse_params(m.group("params"))
            reads = []
            for k, q in enumerate(e["params"]):
                local = defp[k] if k < len(defp) else q
                # The local is a copy of the parameter, and an array parameter is a pointer. Here `uint8_t o[2]`
                # declares a local array, and a local array cannot get its first value from the args member.
                ltype = (local["type"] or q["type"]).strip()
                if local["arr"]:
                    ltype = ltype if ltype.endswith("*") else ltype + " *"
                reads.append(
                    "    %s%s = %s.%s_args.%s;"
                    % (ltype if ltype.endswith("*") else ltype + " ", local["name"], obj, e["entry"], q["name"])
                )
            if e["result"]:
                body = land_returns(body, obj, e["result"])
            # No first value for the result member: the step keeps each `return` of the original above. Thus the step
            # writes the member at the place that makes the value. A zero before it is a store that the original did not
            # make, and for an enum result, zero is a named outcome.
            head = "static void %s_%s(uint8_t *work)\n{\n    (void)work;\n" % (spec["module"], e["entry"])
            head += "\n".join(reads) + ("\n" if reads else "")
            s = s[: m.start()] + head + body + "}" + s[i:]
            mask = code_mask(s)
            done += 1
        if not done:
            notes.append("%s: definition not found" % e["flat"])

    # the golden prologue: the config include is ABOVE the enable gate. Thus the gate can read it, and one gate wraps
    # the declarations.
    gate = "#if %s" % spec["gate"]
    cfg = '#include "protocore_config.h"'
    gi = s.find(gate)
    if gi != -1:
        ci = s.find(cfg)
        if ci == -1 or ci > gi:
            if ci != -1:
                s = s[:ci] + s[s.index("\n", ci) + 1 :]
                gi = s.find(gate)
            s = s[:gi] + cfg + " // the entry point: the enable gate below, and the widths\n\n" + s[gi:]
        if "EMBED_BEGIN_DECLS" not in s:
            gi = s.find(gate)
            eol = s.index("\n", gi) + 1
            # after the gate and the includes that follow it
            k = eol
            while True:
                m2 = re.match(r"[ \t]*#\s*include[^\n]*\n|\s*\n", s[k:])
                if not m2:
                    break
                k += m2.end()
            s = s[:k] + DECLS_OPEN + s[k:]

    # a module that calls its own flat names now stages the args and calls the static entry. The borrow is already
    # there, and thus there is no span to fetch.
    #
    # A module with no flat entries has no self-calls to rewrite. The guard is necessary: "|".join over an empty set is
    # the EMPTY STRING. Thus the alternation below becomes `()`, which matches at each `(` in the file with an empty
    # group. The first lookup then raises KeyError on ''. A module that is already on the Ns shape gives that result,
    # and it needs `convert shape` and not `gen`.
    byname = {e["flat"]: e for e in spec["entries"] if e.get("flat")}
    mask = code_mask(s)
    selfcalls = set()
    pat = re.compile(r"(?<![\w.>])(%s)\s*\(" % "|".join(re.escape(k) for k in byname)) if byname else None
    at = 0
    while pat is not None:
        m = pat.search(s, at)
        if not m:
            break
        if not mask[m.start()]:
            at = m.end()
            continue
        e = byname[m.group(1)]
        end = N.close_paren(s, m.end())
        if re.match(OPEN_BRACE_PATTERN, s[end:]):
            at = m.end()  # a definition, not a call
            continue
        a = N.split_args(s[m.end() : end - 1])
        if len(a) != len(e["params"]):
            notes.append("%s: self-call arity %d != %d" % (e["flat"], len(a), len(e["params"])))
            at = m.end()
            continue
        if not enclosing_has_work(s, m.start()):
            notes.append(
                "%s self-call at line %d is inside a helper with no `work` parameter; give the helper "
                "`uint8_t *work` and read its operands off the Ns args" % (e["flat"], s[: m.start()].count(chr(10)) + 1)
            )
            at = m.end()
            continue
        staging = ["%s.%s_args.%s = %s;" % (obj, e["entry"], q["name"], v) for q, v in zip(e["params"], a)]
        staging.append("%s_%s(work);" % (spec["module"], e["entry"]))
        try:
            s = N.rewrite(s, m.start(), end, staging, "%s.%s" % (obj, e["result"] or "ok"), pat, mask)
            selfcalls.add(e["entry"])
            mask = code_mask(s)
            at = 0
        except ValueError as ex:
            notes.append("%s self-call at line %d: %s" % (e["flat"], s[: m.start()].count(chr(10)) + 1, ex))
            at = m.end()

    # `return other_entry(...);` becomes the staging, the call, and then the result member assigned to itself - the
    # value is already where the caller reads it. Drop the self-assignment. A comment the return carried describes the
    # call. Thus it goes up onto the call, and does not go with the line. `return protocore_eip_build(...); // no
    # command-specific data` of enip is the shape.
    s = drop_self_assign(s, obj)
    s = drop_flat_protos(s, {e["flat"] for e in spec["entries"]})

    # An entry that this file calls above its definition needs a prototype. Without one, the call is an implicit
    # declaration with external linkage. The `static` definition below then conflicts with it.
    if selfcalls:
        first = re.search(STATIC_ENTRY_PATTERN % spec["module"], s, re.M)
        if first:
            protos = "// The entries this file calls before reaching their definitions.\n" + "".join(
                "static void %s_%s(uint8_t *work);\n" % (spec["module"], n) for n in sorted(selfcalls)
            )
            s = s[: first.start()] + protos + "\n" + s[first.start() :]

    pending_accessor = None
    if not spec.get("owns_state", True):
        # No file-static context: the module holds nothing. Thus there is no span to take and no borrow to carve. The
        # file tls_policy.c is the shape, and the note tells this at the place of the context.
        first = re.search(STATIC_ENTRY_PATTERN % spec["module"], s, re.M)
        if first:
            s = (
                s[: first.start()]
                + "// --- the entries -----------------------------------------------------------\n\n"
                + "// No context and no borrow: every operand is the caller's. The borrow an entry takes is\n"
                + "// never read.\n\n"
                + s[first.start() :]
            )
    elif spec.get("span") and spec["span"].split("(")[0] not in s:
        pool = POOLS[spec.get("pool", "secure")]
        accessor = (
            "\n// --- the program's shared state, beside the namespace not on it -------------\n\n"
            "// The one owned instance, private to this TU: the pointer to the bytes this module took for\n"
            "// itself. A caller that hands in its own borrow never reaches it.\n"
            "typedef struct\n{\n"
            "    uint8_t *span; ///< %s persistent bytes, or null while the pool was short\n"
            "} %sOwnCtx;\nstatic %sOwnCtx s_own;\n\n"
            "// Not an entry: an entry takes a borrow and this is where that borrow comes from.\n"
            "uint8_t *%s\n{\n"
            "    if (s_own.span == NULL)\n    {\n"
            "        protocore_span sp = %s(%s);\n"
            "        if (span.ok(sp))\n        {\n            s_own.span = sp.buf;\n%s        }\n    }\n"
            "    return s_own.span; // null while the pool was short, which every entry refuses\n}\n\n"
        ) % (
            spec["borrow"],
            obj,
            obj,
            spec["span"].replace("()", "(void)"),
            pool["call"],
            spec["borrow"],
            seat_defaults(spec, spec["module"].upper())[0],
        )
        pending_accessor = accessor
        if pool["include"] not in s:
            k = s.index(INCLUDE_DIRECTIVE)
            s = s[:k] + pool["include"] + " " + pool["why"] + "\n" + s[k:]

    # the point of the shape: the context moves into the borrow, with offsets and an assert
    s = funnel(s, spec["module"], spec["borrow"], notes, seat_defaults(spec, spec["module"].upper())[1])
    # The accessor goes in AFTER the carve. A non-zero default dereferences <PRE>_CTX, and the funnel defines <PRE>_CTX.
    # An accessor before it calls a macro with its declaration lower in the file, and gcc reads that as an implicit
    # function.
    if pending_accessor:
        ctx_macro = re.search(r"^#define %s_CTX\(w\)[^\n]*\n" % spec["module"].upper(), s, re.M)
        anchor = re.search(STATIC_ENTRY_PATTERN % spec["module"], s, re.M)
        at = ctx_macro.end() if ctx_macro else (above_capability_split(s, anchor.start()) if anchor else None)
        if at is not None:
            s = s[:at] + pending_accessor + s[at:]
    s = drop_void_work(s)
    # The accessor above tells that each entry refuses a null borrow. The funnel puts the dereference in. Thus the
    # refusal goes in directly after it, for each entry that gets one.
    s = guard_borrow(s, spec["module"].upper())

    # The step installs each entry with no condition, because the namespace has one shape in each build. Thus a host
    # build gets the same call surface as a target, and the suite covers all of it.
    defn = "%s %s = {\n%s};" % (
        ns,
        obj,
        "".join(".%s = %s_%s,\n" % (e["entry"], spec["module"], e["entry"]) for e in spec["entries"]),
    )
    # A vtable module already HAS an initializer, because it exports that table. Thus the old initializer goes out
    # before the step adds the new one. If not, the file defines the object two times.
    if spec.get("from") == "vtable":
        old = re.search(
            r"^(?:const\s+)?%s\s+%s\s*=\s*\{.*?\};[ \t]*\r?\n" % (re.escape(ns), re.escape(obj)), s, re.M | re.S
        )
        if old:
            s = s[: old.start()] + s[old.end() :]
            mask = code_mask(s)

    # Before the closing #endif of the gate. Thus the namespace definition is inside the capability. That is correct
    # only when that #endif closes the file, which means that only whitespace comes after it. An inner capability arm
    # near the end of the file is NOT the gate. If the initializer goes before it, no binding holds an entry with its
    # definition after it. A source with no gate takes the end of the file, and the shape pass below wraps it.
    end = gate_endif(s)
    s = s[:end] + defn + "\n\nEMBED_END_DECLS\n\n" + s[end:]
    # the golden file shape is the same pass that `shape` runs. Thus it runs here, and it is not a second command that a
    # conversion can forget: config alone above the gate, all other text below
    s, how = shape_text(s, p, spec.get("gate"))
    notes.append("shape: " + how)
    emit(p, s)
    return notes


GATE = re.compile(r"^#if\s+\(?PROTOCORE_(?:ENABLE|TLS|HAS)_\w[^\n]*", re.M)
# The two files of the golden say different things about the same include, because it is there for different reasons.
# The .c reads the enable gate from it, and the .h needs only the widths. The words of the source are not correct in a
# header. The gate below the config include of a header is the same gate, but the header does not read it.
CONFIG_INC = '#include "protocore_config.h" // the entry point: the enable gate below, and the widths\n'
CONFIG_INC_H = CONFIG_INCLUDE_LINE


ARM = re.compile(r"^#if\s+!?\w+\s*\n(?:[ \t]*#\s*include[^\n]*\n)*#endif[^\n]*\n", re.M)


def order_includes(tail):
    """Inside the gate, the capability arms come first, then the unconditional includes.

    sha256.c opens `#if PROTOCORE_HAS_HW_SHA / #endif`, then `#if !PROTOCORE_HAS_HW_SHA` with the
    software include, and only then the includes both arms need. An arm buried under the plain
    includes reads as an afterthought and not as the seam.
    """
    m = re.match(r"((?:[ \t]*(?:#\s*(?:include|if|endif)[^\n]*)?\n)*)", tail)
    if not m or not m.group(1).strip():
        return tail
    block, rest = m.group(1), tail[m.end() :]
    arms = ARM.findall(block)
    plain = ARM.sub("", block)
    plain = [ln for ln in plain.splitlines() if ln.strip()]
    if not arms:
        return tail
    return "".join(arms) + "\n".join(plain) + ("\n" if plain else "") + rest


def shape_file(p):
    """shape_text against a file on disk."""
    if not os.path.exists(p):
        return "missing"
    s = io.open(p, encoding="utf-8").read()
    out, how = shape_text(s, p)
    if out != s:
        emit(p, out)
    return how


def shape_text(s, p, gate=None):
    """Put a file's includes, and everything else, where the golden puts them.

    Above the gate: the config include, and only that. A source that includes its own header there gets the enable flag
    through the module, and not through the config. A context or a static_assert there compiles when the capability is
    off.

    `gate` names the enable macro of the module. Without it, the step takes the first `#if PROTOCORE_*` in the file. An
    inner capability arm that opens before the gate then goes to the top in its place. There it holds the includes and
    the real gate, and a host build compiles the data model without its header.
    """
    orig = s
    g = re.search(r"^#if\s+\(?%s\b[^\n]*$" % re.escape(gate), s, re.M) if gate else None
    if not g:
        g = GATE.search(s)
    if not g:
        return s, "no enable gate"

    head, gate_line, tail = s[: g.start()], g.group(0), s[g.end() :].lstrip("\n")
    # The file comment stays on top: the license banner (a run of // lines) and the doc block after it. The pattern also
    # matches a file with a banner and no /** */. If not, its banner goes below the gate, and the license must be the
    # first thing in the file.
    m = re.search(r"\*/[ \t]*\n", head)
    if m:
        cut = m.end()
    else:
        b = re.match(r"(?:[ \t]*//[^\n]*\n)+", head)
        cut = b.end() if b else 0
    comment = head[:cut].rstrip("\n")
    moved = head[cut:].strip("\n")
    moved = re.sub(r'^#\s*include\s+"protocore_config\.h"[^\n]*\n?', "", moved, flags=re.M).strip("\n")

    # The include guard is the outermost thing in a header: it wraps the gate, and the gate does not wrap it. The
    # pattern uses `(?:\n|\Z)`, because the step above removes the last newline of `moved`. A pattern that needs a
    # newline fails on a header whose guard is the LAST thing before the gate. The guard then goes below the gate, and
    # not above it.
    GUARD_RE = r"^#ifndef (\w+)[ \t]*\n#define \1[ \t]*(?:\n|\Z)"
    guard = ""
    gm = re.search(GUARD_RE, moved, re.M) or re.search(GUARD_RE, tail, re.M)
    if gm:
        guard = gm.group(0).rstrip("\n") + "\n"
        moved = moved.replace(gm.group(0), "", 1).strip("\n")
        tail = tail.replace(gm.group(0), "", 1).lstrip("\n")

    # a header opens DECLS inside the gate. Thus what it wraps is what the gate compiles
    decls = ""
    if p.endswith(".h") and "EMBED_BEGIN_DECLS" in moved:
        moved = moved.replace("EMBED_BEGIN_DECLS", "").strip("\n")
        decls = "\nEMBED_BEGIN_DECLS\n"

    tail = order_includes(tail)

    cfg_inc = CONFIG_INC_H if p.endswith(".h") else CONFIG_INC
    out = comment + "\n\n" + (guard + "\n" if guard else "") + cfg_inc + "\n" + gate_line + "\n" + decls
    if moved:
        out += "\n" + moved + "\n"
    out += "\n" + tail

    if len(out) < len(orig) * 0.95:
        return orig, "REFUSED: output shrank"
    if out.count("{") != orig.count("{") or out.count("}") != orig.count("}"):
        return orig, "REFUSED: braces changed"
    if out == orig:
        return orig, "already golden"
    return out, "config alone above the gate, %d lines moved below" % len(moved.splitlines())


PROVIDES_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)", re.M)
PROVIDES_BRACE = re.compile(r"\}\s*(\w+)\s*;")
PROVIDES_EXTERN = re.compile(r"^\s*extern\s+\w+\s+(\w+)\s*;", re.M)
PROVIDES_TYPEDEF = re.compile(r"typedef(\s[^;{]*);")


def provided_names(text):
    """The names a header gives: each macro, each name after a `}`, each extern, and each typedef."""
    names = set(PROVIDES_DEFINE.findall(text)) | set(PROVIDES_BRACE.findall(text)) | set(PROVIDES_EXTERN.findall(text))
    for m in PROVIDES_TYPEDEF.finditer(text):
        head = m.group(1).rstrip()
        cut = word_before(head)
        if cut < len(head):
            names.add(head[cut:])
    return names


def gate_endif(s):
    """Where the namespace initializer goes: just before the `#endif` that closes the whole file.

    `$` under re.M matches the end of EACH line. Thus a pattern for "an #endif with only whitespace after it" matches
    the first #endif with a blank line after it. That #endif can close an inner capability arm. The initializer then
    goes inside that arm, such as `#if PROTOCORE_ENABLE_PQC_KEX`. No binding then holds the entries below it, and no
    build without PQC links. A source with no gate takes the end of the file, and the shape pass wraps it.
    """
    m = re.search(r"^[ \t]*#[ \t]*endif\b[^\n]*\n\s*\Z", s, re.M)
    return m.start() if m else len(s.rstrip()) + 1


def classify_includes(s):
    """The header's includes, split into the ones that move down to the .c and the ones that stay.

    Each include of the header moves down, because the golden header has only the config. The exception is an include
    that the header's OWN text still needs. A public struct with a by-value member of a type from that include needs it
    for its declaration. If the include moves, the header names a type with no declaration. DtlsConn of dtls_conn holds
    a DtlsRecordKeys, a DtlsReplayWindow and a Tls13KeySchedule, and needs all three includes.
    """
    kept = "\n".join(module_types(s) + module_macros(s, ""))
    moved, held = [], []
    for x in re.findall(r'^#\s*include\s+("[^"]+")', s, re.M):
        if "protocore_config.h" in x:
            continue
        inc = os.path.join(R, "src", x.strip('"').replace("/", os.sep))
        names = set()
        if os.path.exists(inc):
            names = provided_names(io.open(inc, encoding="utf-8").read())
        if any(re.search(WHOLE_WORD_PATTERN % re.escape(n), kept) for n in names if n):
            held.append(x)
        else:
            moved.append(x)
    return moved, held


def prune_header(p):
    """Drop an include the header never uses. The golden's only include is protocore_config.h."""
    s = io.open(p, encoding="utf-8").read()
    dropped = []
    for m in re.finditer(r'^#\s*include\s+"([^"]+)"[^\n]*\n', s, re.M):
        rel = m.group(1)
        if "protocore_config.h" in rel:
            continue
        inc = os.path.join(R, "src", rel.replace("/", os.sep))
        if not os.path.exists(inc):
            continue
        names = provided_names(io.open(inc, encoding="utf-8").read())
        body = s.replace(m.group(0), "")
        if any(re.search(WHOLE_WORD_PATTERN % re.escape(n), body) for n in names):
            continue
        s = body
        dropped.append(os.path.basename(rel))
    if dropped:
        emit(p, s)
    return dropped


# A test of the BORROW for null. Only a bare `work`, and not `e->work` or `s->work`. Those name a struct member with the
# name work, which is not the borrow, and which can correctly be null.
NULL_BORROW = re.compile(r"^\s*(?:!\s*work|work\s*==\s*NULL|NULL\s*==\s*work)\s*$")
MEMBER_WORK = re.compile(r"(?:->|\.)\s*work\b")


def split_or(cond):
    """Top-level `||` operands of a condition, literal- and paren-aware, with their separators."""
    mask = code_mask(cond)
    parts, depth, start = [], 0, 0
    i = 0
    while i < len(cond):
        if not mask[i]:
            i += 1
            continue
        c = cond[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and c == "|" and i + 1 < len(cond) and cond[i + 1] == "|":
            parts.append(cond[start:i])
            start = i + 2
            i += 2
            continue
        i += 1
    parts.append(cond[start:])
    return parts


def drop_null_borrow(src, notes):
    """Remove every `!work` disjunct from an `if` condition. Returns the new text.

    A borrow comes from the arena. Thus `if (!work)` is dead code on each call, because the branch cannot run. The step
    removes the DISJUNCT, and the rest of the guard stays. `if (!work || !X.args.out)` becomes `if (!X.args.out)`,
    because the caller sets an args member, and that member can be null.

    The step reports an `if` whose ONLY condition is the borrow, and does not rewrite it. A deletion of that `if` also
    deletes the block that it guards. That is a control-flow change for a person to read, and not a change for a sweep
    to apply.
    """
    mask = code_mask(src)
    out, changed = [], 0
    pos = 0
    for m in re.finditer(r"\bif\s*\(", src):
        if not mask[m.start()]:
            continue
        close = N.close_paren(src, m.end())
        cond = src[m.end() : close - 1]
        if "work" not in cond or MEMBER_WORK.search(cond):
            continue
        parts = split_or(cond)
        keep = [p for p in parts if not NULL_BORROW.match(p)]
        if len(keep) == len(parts):
            continue
        line = src.count("\n", 0, m.start()) + 1
        if not keep:
            notes.append("line %d: `if (%s)` guards only the borrow; delete the block by hand" % (line, cond.strip()))
            continue
        out.append(src[pos : m.end()])
        # Re-join on the separator the file already used. Thus a multi-line condition stays multi-line.
        out.append("||".join(keep).strip())
        pos = close - 1
        changed += 1
    out.append(src[pos:])
    return "".join(out), changed


# The extern-table handle shape. Its name is HANDLE_* and not NS_*, because NS_ENTRY above already means `void
# (*f)(struct XInternal *)` of the pimpl shape. A second use of that name shadows it.
HANDLE_STRUCT = re.compile(r"typedef struct\s*\{(?P<body>.*?)\}\s*(?P<ns>\w+Ns)\s*;", re.S)


# A control keyword before a name means that the text after it is a call, and not a declaration. To a pattern that looks
# only at the class of the byte before it, `return protocore_x(a);` reads as `void protocore_x(...)` does.
_NOT_A_TYPE = {"return", "if", "while", "for", "switch", "sizeof", "case", "do", "else", "typedef"}


def is_declaration(src, start, end):
    """Is the `name(args)` spanning [start, end) a declaration or definition, and not a call?

    With `;` or `{` after it, and a type before it. The step needs both halves. `foo(protocore_x(a));` has `)` after it,
    and `x = protocore_x(a);` has `;` after it but `=` before it.
    """
    j = end
    while j < len(src) and src[j] in " \t\r\n":
        j += 1
    if j >= len(src) or src[j] not in ";{":
        return False
    i = start - 1
    while i >= 0 and src[i] in " \t\r\n":  # newlines too: a wrapped return type is still a type
        i -= 1
    if i < 0 or not (src[i].isalnum() or src[i] in "_*"):
        return False
    if src[i] == "*":
        return True
    k = i
    while k >= 0 and (src[k].isalnum() or src[k] == "_"):
        k -= 1
    return src[k + 1 : i + 1] not in _NOT_A_TYPE


def ns_struct_span(hsrc, ns):
    """(start, body_start, body_end, end) of `typedef struct { ... } <ns>;`, by BRACE MATCHING.

    Not by a non-greedy regex from `typedef struct` to `} <ns>;`. That expression matches from the FIRST typedef struct
    in the file, because no earlier `}` has a name that ends in Ns after it. Thus its body takes each struct between
    them. The members of those structs then read as operands. The module http_parser has a `reset` field in an unrelated
    struct AND a `reset` entry, and each `HttpParser.reset(work)` call site then becomes `HttpParserV.reset`.

    On sha256, this fault has no effect only by chance. A copy of its body into a new `typedef struct { ... }` gives the
    same three args structs again. On other modules, the fault breaks the build.
    """
    mask = code_mask(hsrc)
    close = None
    for m in re.finditer(r"\}\s*%s\s*;" % re.escape(ns), hsrc):
        if mask[m.start()]:
            close = m
    if close is None:
        return None
    depth, i = 0, close.start()
    while i >= 0:
        if mask[i]:
            if hsrc[i] == "}":
                depth += 1
            elif hsrc[i] == "{":
                depth -= 1
                if depth == 0:
                    break
        i -= 1
    if i < 0:
        return None
    head = re.search(r"typedef\s+struct\s*$", hsrc[:i])
    if not head:
        return None
    return head.start(), i + 1, close.start(), close.end()


HANDLE_EXTERN = re.compile(r"^[ \t]*extern[ \t]+(?P<ns>\w+Ns)[ \t]+(?P<obj>\w+)[ \t]*;[ \t]*$", re.M)
HANDLE_FN = re.compile(
    r"^[ \t]*void[ \t]*\([ \t]*\*[ \t]*const[ \t]+(?P<name>\w+)[ \t]*\)[ \t]*"
    r"\([ \t]*uint8_t[ \t]*\*[ \t]*restrict[ \t]+work[ \t]*\)[ \t]*;[ \t]*$",
    re.M,
)


def split_handle(hsrc):
    """The namespace struct's members, split into the DATA a caller writes and the ENTRIES it calls.

    A const table cannot carry a writable member. Thus the two have to become two objects. Returns
    (ns, obj, data_lines, entry_names), or None when the header is not on the extern-table shape.
    """
    # Classify on the text with NO COMMENTS. Both patterns end at the semicolon, and then need the end of the line.
    # datalink.h has `void (*const init)(uint8_t *work); ///< link-layer bring-up (RFC 1122 sec 2)`. On the raw text,
    # the doc comment at the end makes that line DATA. The struct then has no entries, and the run drops the module. No
    # skip line shows it, because a header that is "not on the extern-table shape" is not an error.
    #
    # The mask keeps the length. Thus an offset into it is also an index into the raw text. The step takes the data
    # lines from the RAW header, because the comments go in the Vars struct that they document.
    mask = code_mask(hsrc)
    masked = "".join(ch if (mask[i] or ch == "\n") else " " for i, ch in enumerate(hsrc))
    m = HANDLE_EXTERN.search(masked)
    if not m:
        return None
    ns, obj = m.group("ns"), m.group("obj")
    span = ns_struct_span(masked, ns)
    if not span:
        return None
    _, bstart, bend, _ = span
    data, entries = [], []
    raw_lines = hsrc[bstart:bend].splitlines()
    for i, line in enumerate(masked[bstart:bend].splitlines()):
        e = HANDLE_FN.match(line)
        line = raw_lines[i]
        if e:
            entries.append(e.group("name"))
        elif line.strip():
            data.append(line.rstrip())
    if not entries:
        return None
    while data and not data[-1].strip():
        data.pop()
    return ns, obj, data, entries


def handle_members(data_lines):
    """The member NAMES that a caller writes. Thus the step can move its call sites onto the vars object.

    The step reads a function-pointer member from INSIDE its parentheses. The last identifier on the line is the last
    PARAMETER, and not the member. The header presentation.h has the callback `void (*poll)(uint8_t slot);`, and its
    last identifier is `slot`. Then each `HttpConn.poll` call site stays, and points at a member that moved.
    """
    out = []
    for line in data_lines:
        line = re.sub(r"//.*|/\*.*?\*/", "", line).strip().rstrip(";")
        if not line:
            continue
        fp = re.search(r"\(\s*\*\s*(?:const\s+|volatile\s+)*([A-Za-z_]\w*)\s*\)\s*\(", line)
        if fp:
            out.append(fp.group(1))
            continue
        m = re.search(r"([A-Za-z_]\w*)[ \t]*(?:\[[^\]]*\])?$", line)
        if m:
            out.append(m.group(1))
    return out


def reshape_handle(hsrc, csrc, mod, ns, obj, data, entries):
    """The extern table becomes a `static const` one, and the operands move to `<Obj>V`.

    The definition of an extern table is in another translation unit. Thus a call through it is INDIRECT, and the
    compiler cannot read the pointer. On sha256 with the RFC 6234 vectors, the extern form keeps one indirect call and
    one live symbol FOR EACH ENTRY. This is true at each optimization level, -O2 -flto too.

    An initializer of the table in the HEADER makes the table a compile-time fact. The call then goes to a named
    function as a direct call. The image then has no indirect call and no symbol.
    """
    vars_t, objv = obj + "Vars", obj + "V"
    # The step fills this in below, after it reads the bindings. Two entries can share ONE implementation, and then they
    # must also share the generated name.
    entry_name = {}

    bind, data_init, entry_order = {}, [], []
    init = re.search(TABLE_INITIALIZER_PATTERN % (re.escape(ns), re.escape(obj)), csrc, re.S)
    if init:
        entry_set = set(entries)
        # LINE BY LINE, because an initializer can be conditional. The file network.c guards `.dns = &Dns` with `#if
        # PROTOCORE_ENABLE_DNS`. A regex over the whole body drops the directives. Then the member has no value, and it
        # is NULL at run time with no compile-time message.
        #
        # The step keeps a directive line as it is, and classifies only a `.name = value` line. A binding can WRAP. The
        # file forwarded_trust.c writes `.protocore_forwarded_effective_ip =` with the implementation name alone on the
        # next line.
        #
        # Line by line, the first half has no value and the second has no `.name`. Thus BOTH go through the `if not m:
        # continue` below. The member keeps its position in the Ns struct with no binding. That is a NULL in a
        # `static const` table. The table compiles and links, and fails with a segfault on the first call through it.
        #
        # Consecutive lines that are not directives are ONE chunk, and a directive still breaks the chunk. Thus the
        # guarded arms keep their guards.
        chunks, buf = [], []
        for line in init.group(1).splitlines():
            if line.strip().startswith("#"):
                if buf:
                    chunks.append((False, " ".join(buf)))
                    buf = []
                chunks.append((True, line.rstrip()))
                continue
            if line.strip():
                buf.append(line.strip())
        if buf:
            chunks.append((False, " ".join(buf)))

        for is_directive, chunk in chunks:
            bare = chunk.strip().rstrip(",")
            if is_directive:
                # A directive is a part of BOTH halves, because the entries under it and the data under it have the same
                # condition. The file protocol.c binds .on_event only under #if PROTOCORE_ENABLE_OBSERVABILITY. If the
                # entry half loses the guard, the table of the header names a function that is only there when the flag
                # is on. Then each env with the flag off fails to link, and the source compiles with no error.
                data_init.append((None, chunk))
                entry_order.append((None, chunk))
                continue
            # One line can have more than one member. rng.c has `RngNs Rng = {.fill = rng_fill, .reseed = rng_reseed};`
            # on one line. A match of `.name = rest-of-line` binds the first member to all the text after it, and loses
            # the second. Split on TOP-LEVEL commas, because the split of nsconv knows literals and parentheses. Thus a
            # value with a comma inside parentheses or a string stays one piece.
            for piece in N.split_args(bare):
                bound = piece.strip()
                m = re.match(r"\.(\w+)\s*=", bound)
                val = bound[m.end() :].lstrip() if m else ""
                if not val or "\n" in val:
                    continue
                name, val = m.group(1), " ".join(val.split())
                if name in entry_set:
                    bind[name] = val
                    entry_order.append((name, val))
                    continue
                # A DATA member that the table gives a value. The module rfc1951 binds .len_base = len_base and three
                # more pointers to static tables, in the same brace as its entries. A bare `<X>Vars <X>V;` in place of
                # the table gives them zeros. Thus the pointers are NULL. The file compiles and links, and then fails
                # with a segfault on the first use, with no diagnostic.
                data_init.append((name, val))
        # Do NOT drop the directives at the end. They come from a balanced region. Thus the last one is usually
        # the #endif of an #if earlier in the same initializer. worker.c ends with `#if
        # PROTOCORE_ENABLE_PREEMPT_QUEUE / .queue = &PreemptQueue / #endif`. A step that removes the tail takes
        # the #endif, and leaves the #if with no end.
        if not any(n for n, _ in data_init):
            data_init = []
        # EACH entry must have a binding. An entry that the parse does not see keeps its member in the Ns struct, and
        # gets nothing in the brace of the table. A `static const` table fills each member that its initializer omits
        # with zeros. Thus the miss is a NULL function pointer, with no diagnostic at each optimization level. A refusal
        # of the module is a line of output, and a shipped module is a SIGSEGV.
        unbound = [e for e in entries if e not in bind]
        if unbound:
            raise ValueError(
                "initializer binds %d of %d entries; unbound: %s" % (len(bind), len(entries), ", ".join(unbound))
            )

    block = [TYPEDEF_STRUCT, "{"] + data + [TYPEDEF_END_FORMAT % vars_t, ""]
    block += ["/** @brief The operands and the outcome. */", "extern %s %s;" % (vars_t, objv), ""]
    block += ["/** @brief The entries. */", TYPEDEF_STRUCT, "{"]
    block += [TABLE_MEMBER_FORMAT % e for e in entries]
    block += [TYPEDEF_END_FORMAT % ns, ""]
    block += [
        "// What the table binds, defined once in the .c and taking one parameter each: everything",
        "// else an entry needs is an operand in %s or a region of the borrow at a fixed offset." % objv,
    ]
    # One implementation, one generated name. telemetry.c binds BOTH .totalizer_init and .totalizer_reset to
    # telemetry_totalizer_init. A generated name for each entry declares two functions, and the .c can define only one.
    # Then the second has no definition at link time. Thus entries with the same implementation share its new name.
    seen_impl = {}
    for e in entries:
        old = bind.get(e)
        entry_name[e] = (
            seen_impl.setdefault(old, PUBLIC_NAME_FORMAT % (mod, e)) if old else PUBLIC_NAME_FORMAT % (mod, e)
        )
    impl = [entry_name[e] for e in entries]

    # The declarations carry the guards the bindings had. Thus a declaration never outlives the
    # definition it names.
    if any(n for n, _ in entry_order):
        emitted = set()  # two entries sharing an implementation need the declaration once
        for n, v in entry_order:
            if n is None:
                block.append(v)
                continue
            name = entry_name.get(n, PUBLIC_NAME_FORMAT % (mod, n))
            if name in emitted:
                continue
            emitted.add(name)
            block.append("void %s(uint8_t *work);" % name)
    else:
        block += ["void %s(uint8_t *work);" % f for f in impl]
    block += [
        "",
        "// `static const`, initialized HERE. A const object whose initializer every translation",
        "// unit can see is a COMPILE-TIME FACT, so",
        "// `%s.%s(work)` resolves to a named function and becomes a DIRECT call. An extern table" % (obj, entries[0]),
        "// against a definition in the .c leaves the call indirect and the symbol live at every",
        "// level, -O2 -flto included.",
        "static const %s %s __attribute__((unused)) = {" % (ns, obj),
    ]
    if any(n for n, _ in entry_order):
        for n, v in entry_order:
            block.append(
                v if n is None else DESIGNATED_INIT_FORMAT % (n, entry_name.get(n, PUBLIC_NAME_FORMAT % (mod, n)))
            )
    else:
        block += [DESIGNATED_INIT_FORMAT % (e, f) for e, f in zip(entries, impl)]
    block += ["};"]

    span = ns_struct_span(hsrc, ns)
    hout = hsrc[: span[0]] + "\n".join(block) + hsrc[span[3] :]
    # The declaration goes with the comment that starts it. If the step removes the line alone, `/** @brief The one
    # symbol this module exports. */` stays above the text that comes after it.
    hout = re.sub(
        r"(?:^[ \t]*(?:/\*\*(?:(?!\*/).)*?\*/|///[^\n]*)[ \t]*\n)?^[ \t]*extern[ \t]+%s[ \t]+%s[ \t]*;[ \t]*\n"
        % (re.escape(ns), re.escape(obj)),
        "",
        hout,
        count=1,
        flags=re.M | re.S,
    )
    hout = re.sub(r"\n{3,}", "\n\n", hout)

    # The binding that the .c gives each entry, which the step reads from its initializer. A guess of `<mod>_<entry>` is
    # usually wrong. protocol.c binds `.set_state = set_state` with a bare name, and the guess `protocol_set_state`
    # matches nothing. The header then declares entries that the .c does not define. The link then fails, and the source
    # compiles with no error.
    cout = csrc
    for e, f in zip(entries, impl):
        old = bind.get(e)
        if not old or old == f:
            continue
        # NOT after `.` or `->`, and only where the bytes are CODE. A bound implementation is often a bare word, as
        # `.reset = reset` in protocol.c is. A blind rename then changes two things that it must not change. The first
        # is the MEMBER with that name on another namespace: `HttpConn.reset(...)` becomes
        # `HttpConn.protocore_auth_reset(...)`. The second is the same text inside an #include path, and the include
        # then names a file that is not there.
        #
        # With `(` after it, not `.` or `->` before it, and only in CODE. These three together make this a FUNCTION, and
        # not a different item with the same name:
        #   - `(` excludes a struct member DECLARATION. The module southbound binds `.count = count`,
        #     and its context struct declares `size_t count;` with no dot before it. A rename there
        #     gives the field a new name, and each `->count` use keeps the old name.
        #   - the lookbehinds exclude a member ACCESS on some other namespace.
        #   - code_mask excludes an #include path, and each comment that names the old form.
        cout = sub_code_only(cout, r"(?<![.\w])(?<!->)\b%s\b(?=\s*\()" % re.escape(old), f)
    # The entries must lose `static` at each place that names them. If the step removes it only from the definition, a
    # static forward declaration stays above it. Then each module that declares its entries early gets "static
    # declaration of X follows non-static declaration" one time for each entry. This step runs after the rename, and
    # thus both forms already have the final name.
    for f in impl:
        cout = re.sub(r"\bstatic[ \t]+(void[ \t]+%s[ \t]*\()" % re.escape(f), r"\1", cout)
    # EACH definition, and not only the first. A module with two arms defines its table one time in each arm. The file
    # log.c has one under `#if PROTOCORE_LOG_LEVEL < ...` and a stub under `#else`. If the step changes only the first,
    # the other still defines the table that the header now declares const. Only one arm compiles, and thus a definition
    # in each is correct. The Vars definition KEEPS the data initializers of the table, or they become zero.
    if data_init:
        body = "\n".join(v if n is None else DESIGNATED_INIT_FORMAT % (n, v) for n, v in data_init)
        vardef = "/** @brief The operands and the outcome. */\n%s %s = {\n%s\n};" % (vars_t, objv, body)
    else:
        vardef = "/** @brief The operands and the outcome. */\n%s %s;" % (vars_t, objv)
    cout = re.sub(
        r"^[ \t]*%s[ \t]+%s[ \t]*=[ \t]*\{.*?\};" % (re.escape(ns), re.escape(obj)),
        lambda _m: vardef,
        cout,
        flags=re.S | re.M,
    )
    return hout, cout, objv, handle_members(data)


def sub_code_only(text, pattern, repl):
    """`re.sub`, but only where the bytes are CODE.

    The code_mask step blanks comment and literal bytes, and the path of an #include is a literal. A rename over the raw
    text changes the path as easily as the identifier, and the include then names a file that is not there. For the same
    reason, the step does not change prose in a comment that names the old form.
    """
    mask = code_mask(text)
    out, last = [], 0
    for m in re.finditer(pattern, text):
        if not mask[m.start()]:
            continue
        out.append(text[last : m.start()])
        out.append(repl)
        last = m.end()
    out.append(text[last:])
    return "".join(out)


def move_alias(text, ns, obj, vars_t, objv):
    """`<X>Ns *p = &<X>;` -> `<X>Vars *p = &<X>V;`, when p only ever reaches OPERANDS.

    The file http_client.c takes `HttpClientNs *ns = &HttpClient;` four times, and then writes `ns->ok` and
    `ns->target`. These are operand reads, and not entry calls. The operands are now on the Vars object. Thus an alias
    that points at the table cannot get to them.

    The step refuses when the alias does a CALL (`p->entry(`). Then it needs the table, and one pointer cannot get to
    both halves. The step reports it, and does not guess.
    """
    pat = re.compile(r"\b%s\s*\*\s*(\w+)\s*=\s*&\s*%s\s*;" % (re.escape(ns), re.escape(obj)))
    names = {m.group(1) for m in pat.finditer(text)}
    if not names:
        return text, 0, []
    refused = [n for n in names if re.search(r"\b%s\s*->\s*\w+\s*\(" % re.escape(n), text)]
    if refused:
        return text, 0, refused
    out = pat.sub(lambda m: "%s *%s = &%s;" % (vars_t, m.group(1), objv), text)
    return out, len(names), []


def move_ptr_operands(text, objv, members, ptr_names):
    """`p->operand` -> `<X>V.operand`, where p is a pointer to this namespace.

    A module can hold the table of another module as an injected dependency, as `WorkerNs *workers` in session.h does.
    It then gets to BOTH halves through it. The file protocore.c calls SessionV.workers->start(...) and writes
    SessionV.workers->pump. After the split, one pointer cannot do both, because the operands are no longer in the
    object that it points at.

    Only the OPERAND half moves. The entry calls keep the pointer, which still names the table. Thus the injection does
    not change.
    """
    if not members or not ptr_names:
        return text, 0
    # The anchor is the POINTER, and the step then walks the qualifier back. A pattern with the chain in it, as
    # `(ident(\.|->))*ptr->member`, is greedy across newlines. Thus it can start at a word in the COMMENT above. There,
    # the end of a sentence, a newline and "SessionV." parse as two more links. The match then starts on a comment byte,
    # and the mask check drops it. The site then stays, and its neighbors convert.
    #
    # The qualifier must be a Vars object: `<X>V.<ptr>->member`. The step matches a pointer BY NAME, and a name is not
    # unique. The header tcp.h declares `ConnPoolNs *conn`, and client.c has an unrelated `ClientConn *conn`. Without
    # the qualifier, a bare `conn->pcb` becomes `TCP_CLIENT_CTX(work)->ConnPoolV.pcb`, which is wrong. The `<X>V.` in
    # front tells the two apart with no type analysis. It is also the only shape that the reshape makes: a namespace
    # pointer is a member of the Vars of a module.
    pat = re.compile(
        r"\b\w+V\s*\.\s*(?:%s)\s*->\s*(%s)\b(?!\s*\()"
        % ("|".join(re.escape(p) for p in ptr_names), "|".join(re.escape(m) for m in members))
    )
    mask = code_mask(text)
    out, last, n = [], 0, 0
    for m in pat.finditer(text):
        if not mask[m.start()]:
            continue
        # Walk back over `ident.` / `ident->` links, and stay inside code. `SessionV.workers->pump` is ONE access. If
        # `SessionV.` stays in front, the result is `SessionV.WorkersV.pump`, which is a lookup on the wrong struct.
        start = m.start()
        while True:
            j = start
            while j > 0 and text[j - 1] in " \t" and mask[j - 1]:
                j -= 1
            if j >= 2 and mask[j - 1] and text[j - 2 : j] == "->":
                j -= 2
            elif j >= 1 and mask[j - 1] and text[j - 1] == ".":
                j -= 1
            else:
                break
            k = j
            while k > 0 and mask[k - 1] and (text[k - 1].isalnum() or text[k - 1] == "_"):
                k -= 1
            if k == j:
                break
            start = k
        if start < last:
            continue
        out.append(text[last:start])
        out.append("%s.%s" % (objv, m.group(1)))
        last = m.end()
        n += 1
    out.append(text[last:])
    return "".join(out), n


def ns_pointer_names(tree_text, ns):
    """Every identifier declared as `<ns> *name`. Thus the step can find its `->operand` uses."""
    return {m.group(1) for m in re.finditer(r"\b%s\s*\*\s*(?:const\s+)?(\w+)\s*[;,)=]" % re.escape(ns), tree_text)}


def move_operands(text, obj, objv, members):
    """`<Obj>.<data member>` -> `<Obj>V.<data member>`, and `<Obj>.<entry>(` does not change.

    The step tells them apart by the member NAME, and not by the text after it. Thus it handles a data member that a
    read takes without a call, and an entry that a caller takes by its address. The step skips comment and literal
    bytes, because prose that names the old form is not a call site.
    """
    if not members:
        return text, 0
    pat = re.compile(r"\b%s\.(%s)\b" % (re.escape(obj), "|".join(re.escape(m) for m in members)))
    mask = code_mask(text)
    out, last, n = [], 0, 0
    for m in pat.finditer(text):
        if not mask[m.start()]:
            continue
        out.append(text[last : m.start()])
        out.append("%s.%s" % (objv, m.group(1)))
        last = m.end()
        n += 1
    out.append(text[last:])
    return "".join(out), n


def insert_align_asserts(src, regions):
    """Add one alignment static_assert per unasserted cast region, after the offsets they read.

    The anchor is the LAST item that the asserts need: the size assert of the borrow, or the last `_OFF_` define. Thus
    the offsets and the types already have their declarations. An assert above its own offset does not compile. An
    assert above the Ctx typedef cannot take its alignment.

    @p regions are shapeaudit's "MACRO->Type@OFFSET" strings.
    """
    mask = code_mask(src)
    anchor = -1
    for m in re.finditer(r"\bstatic_assert\s*\(", src):
        if mask[m.start()] and re.search(r"\w_BORROW", src[m.start() : src.find(";", m.start()) + 1]):
            anchor = max(anchor, src.find(";", m.start()) + 1)
    if anchor < 0:
        # The end of the last line that defines an offset: a macro whose name holds `_OFF_` before more of the name.
        for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)", src, re.M):
            name = m.group(1)
            cut = name.find("_OFF_")
            if 0 <= cut < len(name) - len("_OFF_"):
                line_end = src.find("\n", m.end())
                anchor = max(anchor, len(src) if line_end < 0 else line_end)
    if anchor < 0:
        return src

    body = []
    for r in regions:
        macro, rest = r.split("->", 1)
        typ, off = rest.split("@", 1)
        if not off:
            continue
        body.append(
            "static_assert(%s %% _Alignof(%s) == 0,\n"
            '              "%s is not a multiple of alignof(%s) - %s() would return a misaligned "\n'
            '              "pointer; pad the region ahead of it");' % (off, typ, off, typ, macro)
        )
    if not body:
        return src
    note = (
        "\n\n// A region reached through a cast is only aligned if its OFFSET is: the arena aligns the base up to\n"
        "// PROTOCORE_ARENA_MAX_ALIGN, so a borrow is met by aligning its offset alone. Both sides are\n"
        "// compile-time constants, so this is a compile-time claim rather than a runtime branch. The size\n"
        "// assert above bounds the far end of the chain and says nothing about where a region begins.\n"
    )
    return src[:anchor] + note + "\n".join(body) + src[anchor:]


# ===========================================================================
# The MMgr shape
# ===========================================================================
#
# What MMgr settled on, read off include/MMgr/src and not described:
#
#   - an entry has its REAL signature and its REAL return value. There is no args struct, no
#     operands global, and no `uint8_t *work` in place of both.
#   - the dispatch table is `PROTOCORE_NS` - static const - and lives in the HEADER. Thus every
#     translation unit gets its own copy and gcc devirtualizes the call through it.
#   - `PROTOCORE_NS_LAYOUT` pins every member to its dispatch offset at compile time.
#   - the @file block sits AFTER EMBED_BEGIN_DECLS, and the .c has no BEGIN_DECLS at all.
#
# The shape of this tree, where each entry takes `work`, is an encoding of that signature that loses data. The args
# struct IS the parameter list, and the Vars result member IS the return type. Thus the conversion is a decode, and all
# that it needs is already on disk.

WORK_MEMBER = re.compile(r"^[ \t]*void\s*\(\*const\s+(?P<name>\w+)\)\s*\(\s*uint8_t\s*\*restrict\s+work\s*\)\s*;", re.M)

# `const uint8_t *data; ///< the bytes` - one field of an args struct.
ARGS_FIELD = re.compile(
    r"^[ \t]*(?P<type>[A-Za-z_][\w\s\*]*?[\s\*])(?P<name>\w+)\s*(?P<arr>\[[^\]]*\])?\s*;"
    r"(?:[ \t]*///<[ \t]*(?P<doc>[^\n]*))?",
    re.M,
)


def struct_body(s, typename):
    """The text between the braces of `typedef struct { ... } <typename>;`, or ''."""
    for mm in re.finditer(r"typedef\s+struct\s*\{", s):
        # brace_end is the index JUST PAST the `}`. Thus the body stops one short of it and the name
        # that follows starts there.
        end = brace_end(s, mm.end() - 1)
        if end >= len(s):
            continue
        t = re.match(r"\s*(\w+)\s*;", s[end : end + 200])
        if t and t.group(1) == typename:
            return s[mm.end() : end - 1]
    return ""


def args_params(s, args_type):
    """The parameter list an args struct encodes, in order."""
    body = struct_body(s, args_type)
    out = []
    for m in ARGS_FIELD.finditer(body):
        t = re.sub(r"\s+", " ", m.group("type")).strip()
        out.append(
            {
                "type": t,
                "name": m.group("name"),
                "arr": m.group("arr") or "",
                "doc": (m.group("doc") or "").strip(),
            }
        )
    return out


def result_members(s, vars_type):
    """The Vars members that are NOT args - name -> type. These are the return values."""
    body = struct_body(s, vars_type)
    out = {}
    for m in ARGS_FIELD.finditer(body):
        t = re.sub(r"\s+", " ", m.group("type")).strip()
        if t.endswith("Args"):
            continue
        out[m.group("name")] = t
    return out


def body_of(csrc, flat):
    """(start, open_brace, end) of `void <flat>(uint8_t *work) { ... }`, or None."""
    m = re.search(r"^[A-Za-z_][\w \*]*\b%s\s*\([^)]*\)\s*\n?\s*\{" % re.escape(flat), csrc, re.M)
    if not m:
        return None
    ob = csrc.rindex("{", m.start(), m.end())
    # brace_end is one past the `}`; the caller wants the index OF it. Thus the body it slices out
    # does not carry its own closing brace.
    end = brace_end(csrc, ob) - 1
    return (m.start(), ob, end) if end > ob else None


def scan_worked(hpath):
    """Decode a module whose entries take `work` back into real signatures.

    The args struct is the parameter list, and the Vars member that an entry assigns is its return type. The step reads
    both from the files, and does not guess. Thus a module that does not follow a convention comes back with what it
    has.
    """
    s = io.open(hpath, encoding="utf-8").read()
    mod = os.path.splitext(os.path.basename(hpath))[0]
    cpath = hpath[:-1] + "c"
    csrc = io.open(cpath, encoding="utf-8").read() if os.path.exists(cpath) else ""

    nsm = re.search(NS_TYPEDEF_END_PATTERN, s)
    varm = re.search(r"\}\s*(\w+Vars)\s*;", s)
    if not nsm:
        return None
    ns = nsm.group(1)
    vars_t = varm.group(1) if varm else ""
    # The table object, for each form of its declaration. It can be an extern with a definition in the .c, or a static
    # const with its initializer in the header. Thus the pattern matches both. If it matches only extern, each caller of
    # this goes back to camel(module_name).
    objm = re.search(r"^\s*(?:extern|static\s+const)\s+%s\s+(\w+)" % re.escape(ns), s, re.M)
    obj = objm.group(1) if objm else camel(mod)
    objv = ""
    if vars_t:
        vm = re.search(r"^\s*extern\s+%s\s+(\w+)\s*;" % re.escape(vars_t), s, re.M)
        objv = vm.group(1) if vm else obj + "V"

    results = result_members(s, vars_t) if vars_t else {}

    # What the .c binds each member to.
    bind = {}
    init = re.search(TABLE_INITIALIZER_PATTERN % (re.escape(ns), re.escape(obj)), csrc, re.S) or re.search(
        TABLE_INITIALIZER_PATTERN % (re.escape(ns), re.escape(obj)), s, re.S
    )
    if init:
        for m in VTABLE_BIND.finditer(init.group(1)):
            bind[m.group("entry")] = m.group("impl")

    var_doc = {}
    for m in re.finditer(r"@var\s+%s::(\w+)\s+([^\n]*)" % re.escape(ns), s):
        var_doc[m.group(1)] = one_line(re.sub(r"\s+", " ", m.group(2)).strip(), 110)

    entries = []
    for m in WORK_MEMBER.finditer(s):
        name = m.group("name")
        flat = bind.get(name, PUBLIC_NAME_FORMAT % (mod, name))
        # WHICH OPERAND GROUP THIS ENTRY READS. The step asks its body, and does not guess from its name. The convention
        # is <Obj><Entry>Args, but not each module follows it. The key_init of aes128gcm reads Aes128GcmV.key_args,
        # whose type is Aes128GcmKeyArgs, and not Aes128GcmKeyInitArgs. A guess finds no struct, and each entry then
        # reads as an entry with no operands.
        #
        # The prefix guess is still the fallback. It uses the TABLE TYPE'S name and not the
        # module name through camel() - aes128gcm.h declares Aes128GcmKeyArgs and camel("aes128gcm")
        # gives "Aes128gcm", one letter apart.
        params, group = [], name
        span = body_of(csrc, flat)
        if span and objv:
            groups = dict.fromkeys(re.findall(r"\b%s\.((?:\w+_)?args)\b" % re.escape(objv), csrc[span[1] : span[2]]))
            if len(groups) == 1:
                # The name of the member. `args` and `verify_args` are both only names, and the stem-plus-suffix form
                # cannot give the first.
                member = next(iter(groups))
                group = member
                tm = re.search(r"\b(\w+)\s+%s\s*;" % re.escape(member), s)
                if tm:
                    params = args_params(s, tm.group(1))
        if not params:
            params = args_params(s, "%s%sArgs" % (ns[:-2] if ns.endswith("Ns") else obj, camel(name)))

        # The return type: whichever result member this entry's body assigns.
        ret, result = "void", None
        span = body_of(csrc, flat)
        if span and results:
            body = csrc[span[1] : span[2]]
            hits = [r for r in results if re.search(r"\b%s\.%s\s*=" % (re.escape(objv), re.escape(r)), body)]
            if hits:
                # `ok` is the default outcome every entry carries; a narrower one wins.
                result = next((h for h in hits if h != "ok"), hits[0])
                ret = results[result]
        entries.append(
            {
                "entry": name,
                # The operand group this entry stages into, which is not always its own name:
                # aes128gcm has block_init and block_encrypt both staging into block_args.
                "group": group,
                "argmem": group,
                "flat": flat,
                "impl": flat,
                "call": "%s.%s" % (obj, name),
                "ret": ret,
                "result": result,
                "result_type": ret,
                "brief": var_doc.get(name, ""),
                "returns": "",
                "params": params,
            }
        )

    moved, held = classify_includes(s)
    return {
        "from": "worked",
        "macros": module_macros(s, re.search(IFNDEF_PATTERN, s).group(1) if re.search(IFNDEF_PATTERN, s) else ""),
        "types": [t for t in module_types(s) if not re.search(r"\}\s*\w+(Args|Vars|Ns)\s*;\s*$", t)],
        "inlines": module_inlines(s),
        "externs": [x for x in module_externs(s, ns) if vars_t not in x],
        "moved_includes": moved,
        "held_includes": held,
        "module": mod,
        "ns": ns,
        "object": obj,
        "objv": objv,
        "vars": vars_t,
        "gate": find_gate(s),
        "header": os.path.relpath(hpath, R).replace("\\", "/"),
        "source": os.path.relpath(hpath, R).replace("\\", "/")[:-1] + "c",
        "borrow": PROTOCORE_BORROW_FORMAT % snake(obj).upper(),
        "pool": "secure",
        "suites": find_suites(hpath, mod),
        "owns_state": bool(find_context(csrc)),
        "brief": first_sentence(doc_tags(doc_above(s, s.find(IFNDEF)))[0]),
        "entries": entries,
    }


def sig_params(e, names=True):
    """The parameter list an entry declares, borrow first where the caller supplies one."""
    # The borrow is the first parameter of EACH entry. It is not state that a module gets for itself. Its size and its
    # offset each have a static_assert. That pair makes an incorrect feature combination fail to compile, and makes a
    # correct one fit.
    out = ["uint8_t *work" if names else "uint8_t *"]
    for p in e["params"]:
        t = p["type"]
        if p["arr"]:
            t = t if t.endswith("*") else t + " *"
        t = t if t.endswith("*") else t + " "
        out.append("%s%s" % (t, p["name"]) if names else t.strip())
    return ", ".join(out) if out else "void"


def entry_doc(spec, e):
    """An entry's doxygen: its brief, a @param per operand, and @return where it returns one."""
    out = ["/**"]
    b = e["brief"] or e["entry"].replace("_", " ")
    out.append(BRIEF_FORMAT % sentence(b[0].upper() + b[1:] if b else b, "%s." % e["entry"]))
    out.append(" * @param work %s bytes the caller took. Not held past the call." % spec["borrow"])
    for p in e["params"]:
        d = p.get("doc") or "%s." % p["name"].replace("_", " ").capitalize()
        out.append(" * @param %s %s" % (p["name"], one_line(d, 100)))
    if e["ret"] != "void":
        # What the module already published wins. RESULT_DOC's texts describe a member of the
        # operands object - "a call's true/false outcome" - and there is no such member now.
        r = one_line(e.get("returns") or "", 100)
        if not r:
            r = "EMBED_TRUE on success." if e["ret"] == "embed_bool" else "The %s." % e["ret"]
        out.append(" * @return %s" % (r[0].upper() + r[1:] if r else r))
    out.append(" */")
    return out


# Paragraphs of the old namespace block that describe the operands shape. They are no longer true when an entry has its
# own signature.
STALE_DOC = (
    "@var ",
    "_args",
    "sets the members",
    "reads the outcome",
    "off the same handle",
    "and that is\n",
    "operands and reads",
)


def module_prose(original, ns):
    """The paragraphs of the namespace block that stay, for the @file block to keep.

    The step finds the block by what it holds, `@var <ns>::`, and not by the text after it. The block documents the
    members of the namespace, but it is above the OPERANDS struct. Thus an anchor on the type after it matches nothing.

    A converted module keeps the prose that it published. Only the part that documents the mechanism, and not the
    module, goes. That part is the @var list, and the worked example that sets operands. It is also each paragraph that
    talks about a handle that a caller writes to.
    """
    block = None
    for m in re.finditer(r"/\*\*((?:[^*]|\*(?!/))*)\*/", original, re.S):
        if "@var %s::" % ns in m.group(1):
            block = m.group(1)
            break
    if block is None:
        return []
    body = "\n".join(l.lstrip().lstrip("*").rstrip() for l in block.splitlines())
    keep = []
    for i, p in enumerate(x.strip("\n") for x in re.split(r"\n\s*\n", body)):
        t = p.strip()
        if not t:
            continue
        if i == 0 and t.startswith("@brief"):
            continue  # the @file block states the brief itself
        if any(x.strip() in t for x in STALE_DOC):
            continue
        if re.match(r"^\s*\w+\.\w+\(", t):
            continue  # the worked example of setting operands
        keep.append(re.sub(r"^@brief\s*", "", t))
    return keep


# A gate that names real hardware. MMgr gates confinium_externum on PSRAM and dma on DMA, and gates nothing else. The
# same family in ProtoCore is PROTOCORE_HAS_*. A PROTOCORE_ENABLE_* flag is a feature, and CMake decides if a feature is
# in the build. When it is not, CMake does not declare the module target. Thus such a flag wraps nothing.
HARDWARE_GATE = re.compile(r"\bPROTOCORE_(?:HAS|HW)_\w+")


def hardware_gate(gate):
    """The gate to wrap a module in, or '' where CMake alone decides it is in the build."""
    return gate if gate and HARDWARE_GATE.search(gate) else ""


def split_head(original):
    """(license lines, @brief, prose paragraphs, and the tag lines at the end) from the head of a header.

    The head is all the text above the include guard: a license comment, then the @file block of the module. MMgr keeps
    only the license there. Thus the step takes the block apart here, and builds it again below BEGIN_DECLS.
    """
    i = original.find(IFNDEF)
    head = original[:i] if i != -1 else original
    lic = [l for l in head.splitlines() if l.startswith("//")]
    m = re.search(r"/\*\*((?:[^*]|\*(?!/))*)\*/", head, re.S)
    if not m:
        return lic, "", [], []
    body = "\n".join(l.lstrip().lstrip("*").strip() for l in m.group(1).splitlines())
    brief, prose, tags = "", [], []
    for para in (p.strip() for p in re.split(r"\n\s*\n", body)):
        if not para:
            continue
        if para.startswith("@file"):
            para = re.sub(r"^@file[^\n]*\n?", "", para).strip()
            if not para:
                continue
        if para.startswith("@brief"):
            brief = re.sub(r"^@brief\s*", "", para).strip()
            continue
        if re.match(r"^@(author|date|copyright|version)\b", para):
            tags += [l for l in para.splitlines() if l.strip()]
            continue
        prose.append(para)
    return lic, brief, prose, tags


def gen_header_ns(spec, original):
    """The header in MMgr's shape: pinned table, real prototypes, the namespace object beside them."""
    obj, ns = spec["object"], spec["ns"]
    prose = module_prose(original, ns)
    lic, brief, own_prose, tags = split_head(original)
    lines = []

    for mdef in spec.get("macros", []):
        lines += [mdef, ""]
    for t in spec.get("types", []):
        lines += [t, ""]
    for t in spec.get("inlines", []):
        lines += [t, ""]
    for t in spec.get("externs", []):
        lines += [t, ""]
    for t in foreign_types(spec):
        where = defining_header(t)
        if where:
            lines.append('#include "%s" // %s: the type a parameter points at' % (where, t))
        else:
            lines.append("/** @brief %s, as the caller already knows it. */" % t)
            lines.append("struct %s;" % t)
        lines.append("")

    # The table. Every member carries the signature its entry really has.
    lines.extend(
        [
            "/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */",
            TYPEDEF_STRUCT,
            "{",
        ]
    )
    for e in spec["entries"]:
        # WITH PARAMETER NAMES. The table is the surface of the module. A reader looks at it to find what an entry
        # takes, and spatium of MMgr writes it that way:
        #
        #     mmgr_spat (*from)(uint8_t *p, size_t cap);
        #     mmgr_fspat (*read)(mmgr_spat s, size_t len);
        #
        # A bare `embed_bool (*update)(uint8_t *, const uint8_t *, size_t);` sends the reader to the prototype to
        # learn what the two pointers are.
        lines.append("    %s (*%s)(%s);" % (e["ret"], e["entry"], sig_params(e, names=True)))
    lines.extend(
        [
            TYPEDEF_END_FORMAT % ns,
            "PROTOCORE_NS_LAYOUT(%s, %s);" % (ns, ", ".join(e["entry"] for e in spec["entries"])),
            "",
        ]
    )

    for e in spec["entries"]:
        lines += entry_doc(spec, e)
        lines.append("%s %s(%s);" % (e["ret"], e["flat"], sig_params(e)))
    lines.append("")

    # What the module publishes in addition to its entries. It is not a part of the table. Usually it is a span accessor
    # that other modules call. If the step drops it, the public surface of the module loses it.
    carried = carried_declarations(spec, original)
    if carried:
        lines.extend(carried)
        lines.append("")

    lines.append("/** @brief Module namespace. */")
    inits = ", ".join(".%s = %s" % (e["entry"], e["flat"]) for e in spec["entries"])
    lines.append("PROTOCORE_NS %s %s PROTOCORE_UNUSED = {%s};" % (ns, obj, inits))

    # Where the published prose of the module already explains its borrow, a second comment below it that says the same
    # thing is noise.
    if any("borrow" in p.lower() or spec["borrow"] in p for p in prose):
        note = ""
    else:
        note = (
            "// %s, the bytes of this module, is in protocore_config.h, which adds it to its arena.\n"
            "// Its size and its offset are each a static_assert. Thus a feature combination that does not\n"
            "// fit fails to compile, and does not overrun at run time.\n" % spec["borrow"]
        )

    head = "\n".join(lic) + "\n\n"
    g = re.search(r"#ifndef (\w+)\n#define \1", original)
    guard = g.group(1) if g else "PROTOCORE_%s_H" % spec["module"].upper()
    # The @file block sits inside BEGIN_DECLS, which is where MMgr puts it.
    doc = [
        "/**",
        " * @file %s" % os.path.basename(spec["header"]),
        BRIEF_FORMAT % sentence((brief or spec.get("brief", "")).rstrip("."), "%s." % obj),
    ]
    for para in own_prose + prose:
        doc.append(" *")
        doc += [(" * " + l.strip()).rstrip() for l in para.splitlines()]
    if tags:
        doc.append(" *")
        doc += [(" * " + l.strip()).rstrip() for l in tags]
    doc.append(" */")
    filedoc = "\n".join(doc) + "\n\n"
    gate = hardware_gate(spec["gate"])
    return (
        head
        + "#ifndef %s\n#define %s\n\n" % (guard, guard)
        + CONFIG_INCLUDE_LINE
        + "".join(
            "#include %s // the complete type a public struct below holds by value\n" % h
            for h in spec.get("held_includes", [])
        )
        # The rest of the includes of the header. In a gated header these are BELOW the enable gate, because nothing
        # outside the capability compiles. The converted header has no gate, and thus no place below it. Thus the step
        # keeps them. If it drops them, an inline function such as the round of aes_blocks names PROTOCORE_AES_SBOX and
        # mem with no declaration.
        + "".join(
            INCLUDE_LINE_FORMAT % h for h in spec.get("moved_includes", []) if h not in spec.get("held_includes", [])
        )
        + "\n"
        + ("#if %s\n\n" % gate if gate else "")
        + DECLS_OPEN
        + filedoc
        + note
        + "\n"
        + "\n".join(lines)
        + "\n\nEMBED_END_DECLS\n\n"
        + ("#endif // %s\n\n" % gate if gate else "")
        + "#endif // %s\n" % guard
    )


def enclosing_block(s, pos, mask):
    """(open_brace, close_brace) of the INNERMOST block @p pos sits in, or None at file scope.

    The innermost block, and not the block of the function. The declaration of a result local is at the call. Thus the
    block decides if an earlier call already declared that name, and how far the name goes.

    With the function as the key, a call inside a `for` body declares the local there. The next call after the loop then
    gets an assignment to a name outside its scope.

    The rewrite window ends at the block. Thus the step does not rewrite a read BEYOND it, and this is correct. Such a
    read stays as <X>V.<member>, and remaining_vars_reads counts it. The module then refuses, and does not convert into
    a file that does not compile.
    """
    depth, i = 0, pos - 1
    while i >= 0:
        c = s[i]
        if mask[i]:
            if c == "}":
                depth += 1
            elif c == "{":
                if depth == 0:
                    return i, _brace_end(s, i, mask)
                depth -= 1
        i -= 1
    return None


def _brace_end(s, ob, mask):
    """The index of the `}` matching the `{` at @p ob."""
    depth, i = 1, ob + 1
    while i < len(s) and depth:
        if mask[i]:
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if not depth:
                    return i
        i += 1
    return len(s) - 1


DECLARED_FN = re.compile(r"^\s*[A-Za-z_][\w ]*?[\s*](\w+)\s*\([^;{]*\)\s*;", re.M)


def dropped_declarations(original, converted, spec):
    """Function names the old header declared and the new one does not, minus the entries.

    The converted declaration REPLACES the flat declaration of an entry. Thus that name must move. Each other name that
    goes out is a published function that this conversion deletes.
    """
    keep = {e["flat"] for e in spec["entries"]} | {e["entry"] for e in spec["entries"]}
    was = {m.group(1) for m in DECLARED_FN.finditer(original)}
    now = {m.group(1) for m in DECLARED_FN.finditer(converted)}
    return sorted(n for n in was - now if n not in keep)


def undecodable_operands(spec, texts=None):
    """Reads of <X>V in the module's own .c that unwork_source cannot turn into a parameter.

    It rewrites `<X>V.<entry>_args.<member>` to `<member>`, and a write of a result member to a return. It does not
    change other text, such as a flat shared operand or a named operand group. The converted header does not declare
    <X>V. Thus, without its operands, the module does not compile.
    """
    objv = spec.get("objv", "")
    p = os.path.join(R, spec["source"].replace("/", os.sep))
    if not objv or not os.path.exists(p):
        return []
    # The text AFTER the call-site rewrite, when there is one. From the text on disk, this guard sees staging that the
    # rewriter will fold next. The function json_kv_str stages key_args and put_str_args, and calls both entries. That
    # is a call site, and not an operand that the step cannot decode.
    text = (texts or {}).get(p)
    if text is None:
        text = io.open(p, encoding="utf-8", errors="replace").read()
    mask = code_mask(text)
    results = {e.get("result") for e in spec["entries"] if e.get("result")}
    # The place of the body of each entry. The step decodes an operand inside the body of its own entry. Thus a read of
    # `Smb2V.sign_args.msg` from a static helper, or from a DIFFERENT entry, stays with no decode. The module then
    # compiles with those names not declared.
    #
    # The key is the operand GROUP, and a group can be a part of more than one entry. Thus a read can decode if it is in
    # the body of an entry that stages through it.
    spans = {}
    for e in spec["entries"]:
        span = body_of(text, e["flat"])
        if span:
            spans.setdefault(e.get("argmem", e["entry"] + "_args"), []).append((span[1], span[2]))

    out = []
    for m in re.finditer(r"\b%s\.(\w+)" % re.escape(objv), text):
        if not mask[m.start()]:
            continue
        member = m.group(1)
        if member.endswith("args"):
            owner = member
            if any(a <= m.start() <= b for a, b in spans.get(owner, ())):
                continue
        if member in results:
            continue
        out.append((text[: m.start()].count("\n") + 1, member))
    return out


def carried_declarations(spec, original):
    """Prototypes the old header published that no entry wraps, with the doc block above each.

    These belong to the module and are not part of the dispatch table. Thus the conversion has no
    opinion about them - it just has to not lose them.
    """
    objv = spec.get("objv", "")
    cpath = os.path.join(R, spec["source"].replace("/", os.sep))
    csrc = io.open(cpath, encoding="utf-8", errors="replace").read() if os.path.exists(cpath) else ""
    entry_names = {e["flat"] for e in spec["entries"]}

    # What each entry's own body calls: a name in here is one the entry wraps.
    wrapped = set()
    for e in spec["entries"]:
        span = body_of(csrc, e["flat"])
        if not span:
            continue
        body = csrc[span[1] : span[2]]
        for m in re.finditer(r"\b(\w+)\s*\(", body):
            wrapped.add(m.group(1))

    out, seen = [], set()
    for m in DECLARED_FN.finditer(original):
        name = m.group(1)
        if name in entry_names or name in wrapped or name in seen:
            continue
        if objv and objv in m.group(0):
            continue
        seen.add(name)
        doc = doc_above(original, m.start())
        out.append(((doc.rstrip() + "\n") if doc.strip() else "") + m.group(0).strip())
    return out


def gated_dependencies(spec):
    """Headers this one includes that still carry a whole-file enable gate.

    THE CONVERTED HEADER HAS NO GATE, because CMake decides membership, and the only gate in a header is for hardware.
    That is safe only while each header that it needs is in the same position. If smb_client loses its gate and smb2.h
    keeps one, smb_client compiles in each env. In an env where smb2.h compiles to nothing, Smb2SignAlgo is then not
    there.

    So the sweep has an order: a module converts after the modules whose headers it uses. Reported
    and not discovered as  in whichever env happens to build it.
    """
    out = []
    for inc in list(spec.get("held_includes", [])) + list(spec.get("moved_includes", [])):
        rel = inc.strip().strip('"<>')
        p_ = os.path.join(R, "src", rel.replace("/", os.sep))
        if not os.path.isfile(p_):
            continue
        g = find_gate(io.open(p_, encoding="utf-8", errors="replace").read())
        if g:
            out.append((rel, g))
    return out


def fold_comma_calls(s, spec, byname, pat, mask):
    """Fold a call staged inside a COMMA EXPRESSION, and return the new text and how many.

    The tree stages a call in two ways. One way is statements above it. The other is a comma expression in parentheses,
    where a statement cannot go, such as inside a && chain. There, staging above the statement around it runs with no
    condition:

        ok = parse_ed25519_pubkey(...) && raw_len == 64 &&
             (Ed25519V.verify_args.pub = pub.buf, Ed25519V.verify_args.msg = h,
              Ed25519V.verify_args.msg_len = h_len, Ed25519V.verify_args.sig = raw,
              Ed25519.verify(work), Ed25519V.ok);

    This form is easier to convert than the statement form, and gives a better result. The whole expression in
    parentheses IS the call and its result. Thus it becomes the call, with no local and nothing hoisted.

        ok = parse_ed25519_pubkey(...) && raw_len == 64 &&
             Ed25519.verify(work, pub.buf, h, h_len, raw);

    It is also the shape that blocks the most modules. Across sixty modules, it holds 702 of the reads that stay, and
    all other shapes hold 361.

    The step folds a group only when it knows each part between its commas. Each part must be a staged operand for this
    entry, the call, or a read of the result. If not, the step does not change the group, because a part that it does
    not know can be a side effect.
    """
    objv = spec.get("objv", "")
    stage = re.compile(r"^%s\.((?:\w+_)?args)\.(\w+)\s*=\s*(.+)$" % re.escape(objv), re.S)
    n, at = 0, 0
    while True:
        m = pat.search(s, at)
        if not m:
            break
        if not mask[m.start()]:
            at = m.end()
            continue
        e = byname[m.group("e") or m.group("f")]
        call_end = N.close_paren(s, m.end())

        # Inside a comma expression? A comma comes after the call at this depth of parentheses.
        tail = s[call_end:]
        if not re.match(r"\s*,", tail):
            at = m.end()
            continue

        # The parenthesis around it: scan back, count the depth, and stop at the open one.
        depth, i, ob = 0, m.start() - 1, None
        while i >= 0:
            if mask[i]:
                if s[i] == ")":
                    depth += 1
                elif s[i] == "(":
                    if depth == 0:
                        ob = i
                        break
                    depth -= 1
            i -= 1
        if ob is None:
            at = m.end()
            continue
        ce = N.close_paren(s, ob + 1)

        parts = N.split_args(s[ob + 1 : ce - 1])
        vals, seen_call, ok = {}, False, True
        for p_ in parts:
            t = p_.strip()
            if not t:
                ok = False
                break
            if t.startswith("%s.%s" % (spec["object"], e["entry"])) or t.startswith(e["flat"]):
                seen_call = True
                continue
            sm = stage.match(t)
            if sm and sm.group(1) == e.get("argmem", e["entry"] + "_args"):
                vals[sm.group(2)] = " ".join(sm.group(3).split())
                continue
            if e.get("result") and t == "%s.%s" % (objv, e["result"]):
                continue
            ok = False
            break

        want = [q["name"] for q in e["params"]]
        if not (ok and seen_call) or any(w not in vals for w in want):
            at = m.end()
            continue

        borrow = [a.strip() for a in N.split_args(s[m.end() : call_end - 1]) if a.strip()]
        new = "%s.%s(%s)" % (
            spec["object"],
            e["entry"],
            ", ".join(borrow + [vals[w] for w in want]),
        )
        s = s[:ob] + new + s[ce:]
        mask = code_mask(s)
        n += 1
        at = 0
    return s, n, mask


def pp_arm(s, pos):
    """Which preprocessor arms are open at @p pos, as a tuple of directive offsets.

    Two positions share this only when they are in the same arm of the same conditionals. Thus a local with its
    declaration under `#if PROTOCORE_ENABLE_RANGE` gets no assignment from the other side of the `#else`, where it is
    not.
    """
    stack = []
    for m in re.finditer(r"^[ \t]*#\s*(ifdef|ifndef|if|elif|else|endif)\b", s[:pos], re.M):
        d = m.group(1)
        if d in ("if", "ifdef", "ifndef"):
            stack.append(m.start())
        elif d in ("elif", "else"):
            if stack:
                stack[-1] = m.start()
        elif stack:
            stack.pop()
    return tuple(stack)


def rewrite_calls_ns(spec, roots=("src", "test", "examples", "ports", "include")):
    """Fold each call site's staged operands into the call, and give its result a local.

    ```
        Sha256V.hash_args.data = msg;
        Sha256V.hash_args.len = mlen;
        Sha256V.hash_args.out = out;          ->   embed_bool sha256_ok =
        Sha256.hash(ECDSA_HASH(work));                 Sha256.hash(ECDSA_HASH(work), msg, mlen, out);
        if (!Sha256V.ok) { ... }                   if (!sha256_ok) { ... }
    ```

    THE RESULT ALWAYS BECOMES A LOCAL, also where the next statement is the only reader. The step uses one rule for each
    site. A different rule for each shape of reader is a different chance of an error in a place that nothing checks. A
    local is the same change each time. The compiler then finds the only error that it can make: a read outside the
    scope of the local.

    WHAT IT REFUSES. An operand that has no staging in the block directly above the call. A loop can set it, one
    assignment can set it for several calls, or a branch that the call is outside can set it. The step reports each with
    its file and line, and does not change it. A guess there can change the behavior in a way that the suite does not
    see.
    """
    obj, objv = spec["object"], spec.get("objv", "")
    byname = {e["entry"]: e for e in spec["entries"]}
    # path -> the text that this pass makes. Thus a --dry run can tell what it leaves behind, and not the count that is
    # still on disk.
    texts = {}
    if not byname or not objv:
        return 0, [], texts
    # BOTH FORMS OF A CALL. A consumer calls through the namespace object. A module calls its own entries by the flat
    # name: robotics_install stages bind_args and then calls protocore_robotics_bind() directly. Those sites are in the
    # .c of the module, and remaining_vars_reads does not count them. Without this, a read of a struct that is no longer
    # there stays in that file, and that check cannot see it.
    entry_alts = "|".join(re.escape(k) for k in byname)
    flat = {e["flat"]: e for e in spec["entries"] if e.get("flat")}
    byname.update(flat)
    alts = [r"%s\.(?P<e>%s)" % (re.escape(obj), entry_alts)]
    if flat:
        alts.append(r"(?P<f>%s)" % "|".join(re.escape(k) for k in flat))
    pat = re.compile(r"(?<![\w.>])(?:%s)\s*\(" % "|".join(alts))
    # A staged operand, with the comment that some of them have at the end. Without that last group, the line does not
    # match, and the walk stops there. The operand then reads as not staged, and the step skips the site. In a #if arm
    # that no native env compiles, the build then shows nothing.
    stage_any = re.compile(r"^[ \t]*%s\.((?:\w+_)?args)\.(\w+)\s*=\s*(.+?);[ \t]*(//[^\n]*)?$" % re.escape(objv))
    total, skipped = 0, []

    for root in roots:
        base = os.path.join(R, root)
        if not os.path.isdir(base):
            continue
        for dp, _dn, fns in os.walk(base):
            if ".pio" in dp or os.sep + "MMgr" + os.sep in dp:
                continue
            for fn in sorted(fns):
                if not fn.endswith((".c", ".h")):
                    continue
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, R).replace("\\", "/")
                if rel == spec["header"]:
                    continue
                s = io.open(p, encoding="utf-8", errors="replace").read()
                # Both forms. The skip looks for "Umati." and also for the flat names. The file umati.c calls its own
                # entries by their flat names, and not through the object. With only the first form, the step does not
                # see the file. The operand that it stages for one entry then stays in a file whose header no longer
                # declares it.
                if obj + "." not in s and not any(f in s for f in flat):
                    continue
                n, at, carried = 0, 0, {}
                mask = code_mask(s)
                # The comma-expression form first, because it holds all its parts. Thus a fold of it removes staging
                # that the statement walk below cannot get to.
                s, folded, mask = fold_comma_calls(s, spec, byname, pat, mask)
                n += folded
                total += folded
                while True:
                    m = pat.search(s, at)
                    if not m:
                        break
                    if not mask[m.start()]:
                        at = m.end()
                        continue
                    e = byname[m.group("e") or m.group("f")]
                    end = N.close_paren(s, m.end())
                    if re.match(OPEN_BRACE_PATTERN, s[end:]):
                        at = m.end()  # a definition, not a call
                        continue
                    args = [a.strip() for a in N.split_args(s[m.end() : end - 1]) if a.strip()]
                    want = [q["name"] for q in e["params"]]
                    if len(args) > 1:
                        at = m.end()  # already carries its operands
                        continue

                    st = N.statement_start(s, m.start(), mask)
                    # The step folds only a bare `Obj.entry(...);` statement. A call inside a condition or an argument
                    # list has no place for a declaration.
                    stmt_end = N.statement_end(s, end, mask)
                    if s[st : m.start()].strip() or s[end:stmt_end].strip().rstrip(";"):
                        if want:
                            skipped.append(
                                (
                                    rel,
                                    s[: m.start()].count("\n") + 1,
                                    "call is not a statement of its own - convert by hand",
                                )
                            )
                        at = m.end()
                        continue

                    # Walk back over the staging block directly above. The cut starts at the start of the LINE, and not
                    # at the statement. The new text has its own indent. A cut at the statement leaves the old
                    # whitespace in front of it, and the call then has two indents.
                    ln = N.line_start(s, st)
                    vals, cut, notes = {}, ln, []
                    while ln > 0:
                        prev = N.line_start(s, ln - 1)
                        line = s[prev : ln - 1]
                        sm = stage_any.match(line)
                        if not sm:
                            break
                        # The match is on the operand GROUP of the entry, and not on its name. The module aes128gcm
                        # stages block_init through block_key_args, and block_encrypt through block_args. A match on the
                        # name does not fold those sites.
                        if sm.group(1) == e.get("argmem", e["entry"] + "_args"):
                            vals.setdefault(sm.group(2), sm.group(3).strip())
                            # A comment on a staged line says why that operand is what it is, and
                            # the line it sits on is about to go. Carry it to the call.
                            if sm.group(4):
                                notes.insert(0, sm.group(4).strip())
                            cut = prev
                        ln = prev

                    # AN OPERAND WITH NO NEW STAGING STILL HAS THE VALUE OF THE LAST STAGING. <X>V is a plain global.
                    # Thus a sequence of calls often stages the whole set one time, and then only the changes:
                    #
                    # ```
                    #     GhashV.update_args.acc = w->acc;   GhashV.update_args.data = cipher;
                    #     GhashV.update_args.data = aad;     GhashV.update_args.len = cipher_len;
                    #     GhashV.update_args.len = aad_len;  Ghash.update(...);   <- acc still w->acc
                    #     Ghash.update(...);
                    # ```
                    #
                    # For each value that is still not there, walk back to the NEAREST assignment. That assignment gives
                    # the value at this call. Do this only in the SAME BLOCK. An assignment outside the block of the
                    # call can be on a different path or a different iteration. This pass cannot know that.
                    if any(w not in vals for w in want):
                        blk = enclosing_block(s, m.start(), mask)
                        stop_at = blk[0] if blk else 0
                        back = ln
                        while back > stop_at:
                            prev = N.line_start(s, back - 1)
                            if prev < stop_at:
                                break
                            sm = stage_any.match(s[prev : back - 1])
                            if sm and sm.group(1) == e.get("argmem", e["entry"] + "_args"):
                                vals.setdefault(sm.group(2), sm.group(3).strip())
                            back = prev

                    # And what an earlier fold in this block already used. A fold of a call DELETES its staging. Thus a
                    # later call that needs an operand of the earlier call has nothing to walk back to. The step keeps
                    # the value of that operand for it.
                    grp = e.get("argmem", e["entry"] + "_args")
                    blk_here = enclosing_block(s, m.start(), mask)
                    blk_key = blk_here[0] if blk_here else -1
                    for w in want:
                        if w not in vals and (blk_key, grp, w) in carried:
                            vals[w] = carried[(blk_key, grp, w)]
                    missing = [w for w in want if w not in vals]
                    if missing:
                        skipped.append(
                            (
                                rel,
                                s[: m.start()].count("\n") + 1,
                                "operand%s %s not staged above the call"
                                % ("" if len(missing) == 1 else "s", ", ".join(missing)),
                            )
                        )
                        at = m.end()
                        continue

                    call = "%s.%s(%s)" % (obj, e["entry"], ", ".join(args + [vals[w] for w in want]))
                    indent = s[N.line_start(s, st) : st]
                    res, out = e.get("result"), ""
                    if res:
                        local = "%s_%s" % (snake(obj), res)
                        blk = enclosing_block(s, m.start(), mask)
                        # Every read of the result between here and the next call to this object -
                        # that window is what the local has to cover.
                        stop = pat.search(s, stmt_end)
                        # THE ONE THAT COMES FIRST, and not the one that is there. The rule "the next call, or the block
                        # end" lets the window go past the block when another call comes later in the file. A read after
                        # an if/else, whose arms make different calls, then names a local inside the `else`.
                        end_of_block = blk[1] if blk else len(s)
                        stop = min(stop.start(), end_of_block) if stop else end_of_block
                        # READS ONLY. `<X>V.<res> = ...` is a WRITE. Inside the .c of this module, it is an entry that
                        # reports ITS result, and unwork_source makes it a return. If the step rewrites it to the local
                        # of the call of another entry, the function gets `x_n = 0; return;`. That is a bare return in a
                        # size_t function, which gcc only warns about, and the function then returns a wrong value.
                        rd = re.compile(r"\b%s\.%s\b(?!\s*=[^=])" % (re.escape(objv), re.escape(res)))
                        window = s[stmt_end:stop]
                        if rd.search(window):
                            # DECLARE OR ASSIGN. The step looks for the declaration, and does not make a model of
                            # where it can be. A map with the block as its key gives the wrong answer across the arms
                            # of an #if. A map with the arm in its key gives the wrong answer for two calls in the
                            # SAME arm. Thus the question is direct: is there a declaration of this name, earlier in
                            # this block, in an arm that is open here? ALWAYS A DECLARATION, with a new name when the
                            # name is already in use.
                            #
                            # A choice between a declaration and an assignment needs to know if an earlier declaration
                            # is in scope HERE. A map with the block as its key says "already declared" for a call in
                            # the other #if arm, where that declaration does not compile. A map with the arm in its key
                            # says "not declared" for two calls in the same arm, and declares the name two times.
                            #
                            # The local of each call covers only the window up to the next call. Thus the calls share
                            # nothing, and a declaration that cannot collide needs no scope analysis.
                            start_of_block = blk[0] if blk else 0
                            base, k = local, 2
                            while re.search(r"\b%s\b" % re.escape(local), s[start_of_block : m.start()]):
                                local = "%s%d" % (base, k)
                                k += 1
                            out = "%s%s %s = %s;" % (indent, e["ret"], local, call)
                            s = s[:stmt_end] + rd.sub(local, window) + s[stop:]
                        else:
                            # Nothing reads it. The rule is that a result becomes a local. Where there is no result, a
                            # local is a variable that the compiler warns about, and a reader must then find that
                            # nothing uses it.
                            out = "%s%s;" % (indent, call)
                    else:
                        out = "%s%s;" % (indent, call)

                    # A rewrite that gives the same text is not a rewrite. An entry with no operands and no reader of
                    # its result converts `X.init(work);` to `X.init(work);`. Each rewrite starts the scan again. Thus
                    # the step finds that site again, converts it again, and the pass does not end.
                    if out == s[cut:stmt_end]:
                        at = m.end()
                        continue

                    if notes:
                        out += " " + " ".join(notes)

                    for w in want:
                        carried[(blk_key, grp, w)] = vals[w]

                    s = s[:cut] + out + s[stmt_end:]
                    mask = code_mask(s)
                    total += 1
                    n += 1
                    at = 0
                    if n > REWRITE_CAP:
                        raise SystemExit(
                            "rewrite_calls_ns: %s took %d rewrites, past the %d cap - the file was"
                            " NOT written." % (rel, n, REWRITE_CAP)
                        )
                if n:
                    texts[p] = s
                    if DRY:
                        print("   %s: %d call site(s)" % (rel, n))
                    else:
                        io.open(p, "w", encoding="utf-8", newline="").write(s)
    return total, skipped, texts


def remaining_vars_reads(spec, texts=None, roots=("src", "test", "examples", "ports", "include")):
    """How many reads of <X>V are still out there after the rewrite.

    The converted header does not declare <X>V. Thus each of these is a compile error in the next build. The step counts
    them here. Thus the operator knows the number before the build. A conversion that leaves one can then go back as one
    change, and no person must find each site.
    """
    objv = spec.get("objv", "")
    if not objv:
        return 0
    pat = re.compile(r"\b%s\." % re.escape(objv))
    n = 0
    for root in roots:
        base = os.path.join(R, root)
        if not os.path.isdir(base):
            continue
        for dp, _dn, fns in os.walk(base):
            if ".pio" in dp or os.sep + "MMgr" + os.sep in dp:
                continue
            for fn in sorted(fns):
                if not fn.endswith((".c", ".h")):
                    continue
                rel = os.path.relpath(os.path.join(dp, fn), R).replace("\\", "/")
                if rel in (spec["header"], spec["source"]):
                    continue
                full = os.path.join(dp, fn)
                text = (texts or {}).get(full)
                if text is None:
                    text = io.open(full, encoding="utf-8", errors="replace").read()
                if objv not in text:
                    continue
                mask = code_mask(text)
                n += sum(1 for m in pat.finditer(text) if mask[m.start()])
    return n


def unwork_source(spec, write=True, text=None):
    """Give each entry in the .c its real signature back, and turn the operands into parameters.

    `Sha256V.update_args.data` is the parameter `data`, and `Sha256V.ok = EMBED_TRUE;` is `return EMBED_TRUE;`. An
    outcome can have more than one write, such as a default at the top and a final value later. Then a local holds it,
    because a return at the first write leaves the function too early.
    """
    p = os.path.join(R, spec["source"].replace("/", os.sep))
    if not os.path.exists(p):
        return ["no source file"]
    # The caller can give the text to work from. In the real run, the call sites in this file already have their
    # rewrite. Thus a plan from the text on disk is a plan for a different file.
    s = text if text is not None else io.open(p, encoding="utf-8").read()
    objv, notes = spec.get("objv", ""), []

    # A standalone prototype of an entry inside the .c. robotics.c forward-declares
    # protocore_robotics_bind above its own definition. The definition gets its real signature back
    # and the prototype keeps the old one. Thus the two conflict and the module does not compile. The
    # header declares every entry. Thus a second declaration in the .c has nothing to say.
    for e in spec["entries"]:
        # A RETURN TYPE MUST COME BEFORE THE NAME, or this matches a CALL. `protocore_umati_bind(work);` is a statement,
        # and not a declaration. A lazy `[\w \t*]*?` matches the empty string in front of it. The step then deletes the
        # call, and leaves the operand above it with no reader.
        s, gone = re.subn(
            r"^[ \t]*[A-Za-z_]\w*[\w \t*]*[\s*]%s\s*\([^;{]*\)\s*;[ \t]*\n" % re.escape(e["flat"]),
            "",
            s,
            flags=re.M,
        )
        if gone:
            notes.append("%s: dropped %d stale prototype(s) in the .c" % (e["flat"], gone))

    for e in spec["entries"]:
        span = body_of(s, e["flat"])
        if not span:
            notes.append("%s: no definition found, left alone" % e["flat"])
            continue
        start, ob, end = span
        body = s[ob + 1 : end]

        # Operands become parameters.
        if objv:
            # By the OPERAND GROUP of the entry, the same group that gives the scanner the parameter list. A
            # substitution by the entry NAME leaves a read of HmacSha256V.key_args.key in hmac_sha256_init, and its
            # header no longer declares HmacSha256V.
            body = re.sub(
                r"\b%s\.%s\.(\w+)" % (re.escape(objv), re.escape(e.get("argmem", e["entry"] + "_args"))),
                r"\1",
                body,
            )
            # An entry can copy its operands into locals of the same name. An example is `const uint8_t *msg =
            # AesCmacV.mac_args.msg;`. After the conversion it says `const uint8_t *msg = msg;`, which declares the
            # parameter again. The alias IS the parameter, and the line has no job. An alias with a DIFFERENT name still
            # has a job. Thus only the lines that name themselves go.
            body, aliases = drop_self_aliases(body)
            if aliases:
                notes.append("%s: dropped %d operand alias(es) that became `x = x;`" % (e["flat"], aliases))

        res = e.get("result")
        # THE RESULT LOCAL CANNOT SHARE A NAME WITH A PARAMETER. If it does, the two are the same identifier after
        # substitution, and the body means a different thing with no message. The function build_padding of quic_frame
        # takes an operand `n`, and reports its result in `QuicFrameV.n`. After substitution, both are `n`, and the
        # write of the result is then a write of the parameter.
        #
        # The tidy pass that turns `x = X; return x;` into `return X;` then makes the whole entry `return 0;`. That
        # compiles and links, and returns the wrong number, and a build cannot find that error. A local that the body
        # already declares is the same hazard, and gives `conflicting types for 'n'` and `redefinition of 'ok'`.
        if res and objv:
            taken = {q["name"] for q in e["params"]}
            taken |= set(re.findall(r"\b[A-Za-z_]\w*[\s*]+([A-Za-z_]\w*)\s*[;=\[]", body))
            if res in taken:
                res = res + "_result"
                while res in taken:
                    res += "_"
                notes.append("%s: result local renamed to %s, the name was taken" % (e["flat"], res))
                body = re.sub(r"\b%s\.%s\b" % (re.escape(objv), re.escape(e["result"])), "%s.%s" % (objv, res), body)
        if res and objv:
            assigns = list(
                re.finditer(r"[ \t]*%s\.%s\b\s*=(?!=)\s*([^;]+);[ \t]*\n?" % (re.escape(objv), re.escape(res)), body)
            )
            tail_only = len(assigns) == 1 and not body[assigns[0].end() :].strip()
            if tail_only:
                body = body[: assigns[0].start()] + "    return %s;\n" % assigns[0].group(1).strip()
            elif assigns:
                # A local named for the outcome. Thus a bare `return;` still reports it.
                body = re.sub(r"\b%s\.%s\b" % (re.escape(objv), re.escape(res)), res, body)
                body = re.sub(r"\breturn\s*;", "return %s;" % res, body)
                decl = "    %s %s = %s;\n" % (e["ret"], res, "EMBED_FALSE" if e["ret"] == "embed_bool" else "0")
                # The first write is the initializer. Thus it need not also be a statement.
                first = re.search(r"[ \t]*\b%s\b\s*=(?!=)\s*([^;]+);[ \t]*\n" % re.escape(res), body)
                if first and not body[: first.start()].strip():
                    decl = "    %s %s = %s;\n" % (e["ret"], res, first.group(1).strip())
                    body = body[: first.start()] + body[first.end() :]
                if not re.search(r"\breturn\b", body.rstrip().rsplit("\n", 1)[-1] if "\n" in body else body):
                    body = body.rstrip() + "\n    return %s;\n" % res
                body = "\n" + decl + body.lstrip("\n")
                # `ok = X; return ok;` is `return X;`.
                body = re.sub(
                    r"[ \t]*\b%s\b\s*=(?!=)\s*([^;]+);\s*\n([ \t]*)return %s;" % (re.escape(res), re.escape(res)),
                    r"\2return \1;",
                    body,
                )
                # If no assignment to the local then stays, each `return <local>;` returns the initializer, and the
                # declaration is dead. This needs no flow analysis, because no assignment stays.
                rest = body.replace(decl, "", 1)
                if not re.search(r"\b%s\b\s*=[^=]" % re.escape(res), rest):
                    init_val = decl.split("=", 1)[1].strip().rstrip(";").strip()
                    body = re.sub(r"\breturn %s;" % re.escape(res), "return %s;" % init_val, rest)

        # `(void)work;` was there because an entry that read only operands never touched the
        # borrow. Entries take real parameters now, and the ones that use the borrow use it by name.
        if re.search(r"\bwork\b", re.sub(r"^\s*\(void\)work;[ \t]*\n", "", body, flags=re.M)):
            body = re.sub(r"^\s*\(void\)work;[ \t]*\n", "", body, flags=re.M)

        sig = "%s %s(%s)\n{" % (e["ret"], e["flat"], sig_params(e))
        s = s[:start] + sig + body + s[end:]

    # The operands object goes out with its args.
    if objv:
        # The doc comment above it also goes. If not, the comment starts nothing.
        s = re.sub(
            r"(?:^[ \t]*/\*\*(?:[^*]|\*(?!/))*\*/[ \t]*\n)?^[ \t]*%s\s+%s\s*;[ \t]*\n"
            % (re.escape(spec.get("vars", "")), re.escape(objv)),
            "",
            s,
            flags=re.M,
        )

    # The table, rebuilt so it binds the same names in the same order - and it now lives in the
    # header. Thus the .c no longer defines it.
    s = re.sub(
        r"^static\s+const\s+%s\s+%s\s*=\s*\{.*?\};\s*\n" % (re.escape(spec["ns"]), re.escape(spec["object"])),
        "",
        s,
        flags=re.S | re.M,
    )
    s = re.sub(
        r"^%s\s+%s\s*=\s*\{.*?\};\s*\n" % (re.escape(spec["ns"]), re.escape(spec["object"])), "", s, flags=re.S | re.M
    )

    # MMgr's .c files carry no BEGIN_DECLS: the header already gave the declarations linkage.
    s = re.sub(r"^EMBED_BEGIN_DECLS[ \t]*\n+", "", s, flags=re.M)
    parts = re.split(r"^EMBED_END_DECLS[ \t]*\n", s, flags=re.M)
    s = "".join(p.rstrip("\n") + "\n" for p in parts[:-1]) + parts[-1]

    # The enable gate around the whole translation unit goes, unless it names hardware. CMake already decides if this
    # file compiles. A second gate compiles it to nothing, and an env can then have sources that give no symbols.
    if not hardware_gate(spec["gate"]):
        g = re.escape(spec["gate"])
        s = re.sub(r"^#if %s[ \t]*\n\n?" % g, "", s, count=1, flags=re.M)
        s = re.sub(r"\n*^#endif[ \t]*//[ \t]*%s[ \t]*\n?" % g, "\n", s, flags=re.M)
        # The config include's comment named the gate it was there to define.
        s = s.replace(
            '#include "protocore_config.h" // the entry point: the enable gate below, and the widths',
            '#include "protocore_config.h" // the entry point: the widths',
        )

    # The step always gives back the text, and writes it only when `write` is true. Thus the pass can
    # tell what the .c becomes BEFORE it writes. The remaining_vars_reads check skips the source of
    # the module, because this function rewrites that file. Without this, no check sees a read that
    # this function cannot place.
    if write:
        emit(p, s)
    return notes, s


def main():
    global DRY, FORCE
    # A header has the section signs and dashes of its RFC citations. The default code page of the console cannot encode
    # them, and a print of the diff then stops the run with UnicodeEncodeError. The diff is not about those bytes. Thus
    # the step replaces a byte that it cannot encode, and does not stop.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = [a for a in sys.argv if a != "--dry"]
    DRY = len(argv) != len(sys.argv)
    # A conversion that leaves a read of <X>V refuses. --force writes it all the same. The tree then does not compile
    # until a person converts those sites.
    before = len(argv)
    argv = [a for a in argv if a != "--force"]
    FORCE = len(argv) != before
    # `align` takes no operand. With no paths it sweeps src/, and that is the usual way to run it.
    if len(argv) < 3 and not (len(argv) == 2 and argv[1] in ("align", "unnull", "handle")):
        print(__doc__)
        return 2
    sys.argv = argv
    cmd, arg = argv[1], (argv[2] if len(argv) > 2 else "")
    if DRY:
        print("--- DRY RUN: the diff below is what would be written, and nothing was ---")
    if cmd == "ns":
        # The MMgr shape. It decodes a module whose entries take `work` back into real signatures. It writes the header
        # with a pinned table and the namespace object beside it, and gives the .c its signatures again. `--dry` prints
        # the diff and writes nothing.
        hp = os.path.join(R, arg.replace("/", os.sep))
        if not os.path.exists(hp):
            print("no such header: %s" % arg)
            return 2
        spec = scan_worked(hp)
        if not spec:
            print("%s has no <X>Ns table - nothing to convert" % arg)
            return 2
        print("module %s | ns %s | object %s | gate %s" % (spec["module"], spec["ns"], spec["object"], spec["gate"]))
        print(
            "owns state: %s (%s)"
            % (
                spec["owns_state"],
                (
                    "reaches its own span, entries take no borrow"
                    if spec["owns_state"]
                    else "the borrow is a real operand"
                ),
            )
        )
        print("entries:")
        for e in spec["entries"]:
            print("   %-28s %s %s(%s)" % (e["entry"], e["ret"], e["flat"], sig_params(e)))
        # THE CALL SITES DECIDE IF THIS MODULE CONVERTS. Thus the step plans them before it writes. The converted header
        # does not declare <X>V. Thus a site that the rewriter refuses is a translation unit that does not compile. A
        # module with half a conversion is worse than a module with none, because the tree then has neither shape. Thus
        # the step writes only when nothing stays behind.
        print(CALL_SITES_LABEL)
        was_dry = DRY
        globals()["DRY"] = True
        total, skipped, texts = rewrite_calls_ns(spec)
        globals()["DRY"] = was_dry
        print("   rewritten:", total)
        left = remaining_vars_reads(spec, texts)
        if left and not FORCE:
            print("   %sV reads left: %d - NOT CONVERTING" % (spec["object"], left))
            for rel, ln, why in sorted(set(skipped)):
                print(SKIPPED_FORMAT % (rel, ln, why))
            print(
                "\n%s was left alone. Each site above has to be staged in the block directly above\n"
                "its call, or converted by hand, before this module can move. --force writes anyway." % spec["module"]
            )
            return 1
        original = io.open(hp, encoding="utf-8").read()
        header = gen_header_ns(spec, original)
        blocked = gated_dependencies(spec)
        if blocked and not FORCE:
            print("   depends on a header that still carries its enable gate - NOT CONVERTING")
            for rel, g in blocked:
                print("   GATED %s  (#if %s)" % (rel, g))
            print(
                (
                    chr(10) + "%s cannot lose its own gate while these have theirs: its body would"
                    " compile in envs where their contents do not exist. Convert them first."
                )
                % spec["module"]
            )
            return 1
        stuck = undecodable_operands(spec, texts)
        if stuck and not FORCE:
            names = sorted({n for _ln, n in stuck})
            print(
                "   %d read(s) of %sV in its own .c this pass cannot decode: %s - NOT CONVERTING"
                % (len(stuck), spec["object"], ", ".join(names[:8]))
            )
            for ln, n in stuck[:6]:
                print("   STUCK %s:%d  %s.%s" % (spec["source"], ln, spec["objv"], n))
            print(
                "\n%s keeps its operands as shared members, and not in <Entry>Args structs. Thus\n"
                "this pass has no parameter list to read. No change." % spec["module"]
            )
            return 1
        # The new text of the .c, as a plan that the step does not write yet. Thus this step finds each read that the
        # pass cannot place, before the compiler does. remaining_vars_reads skips this file, because unwork_source
        # rewrites it. Without this step, no check sees those reads.
        _notes, csrc_after = unwork_source(
            spec, write=False, text=texts.get(os.path.join(R, spec["source"].replace("/", os.sep)))
        )
        stray = [
            csrc_after[: mm.start()].count(chr(10)) + 1
            for mm in re.finditer(re.escape(spec.get("objv", "") or "@@") + chr(92) + chr(46), csrc_after)
        ]
        if stray and not FORCE:
            print("   %d read(s) of %s left in its own .c - NOT CONVERTING" % (len(stray), spec["objv"]))
            for ln in stray[:6]:
                print("   LEFT %s:%d" % (spec["source"], ln))
            return 1
        gone = dropped_declarations(original, header, spec)
        if gone and not FORCE:
            print("   would DELETE published declarations: %s - NOT CONVERTING" % ", ".join(gone))
            print(
                "\n%s declares functions that the table does not bind, and the entries wrap them.\n"
                "That is the wrapper/flat duplication. Its fix binds the table to the function\n"
                "that is already there, and this pass does not do that. No change." % spec["module"]
            )
            return 1
        if not DRY:
            for p_, text in texts.items():
                io.open(p_, "w", encoding="utf-8", newline="").write(text)
        print(HEADER_LABEL, spec["header"])
        emit(hp, header)
        print(SOURCE_LABEL, spec["source"])
        for n in dict.fromkeys(unwork_source(spec)[0]):
            print(NOTE_MARK, n)
        # Each read of <X>V that stays is a compile error after the header no longer declares it. Thus count them here,
        # before the build finds them.
        print("   %sV reads left: %d" % (spec["object"], left))
        for rel, ln, why in sorted(set(skipped)):
            print(SKIPPED_FORMAT % (rel, ln, why))
        return 0
    if cmd == "shape":
        # The golden's file shape. sha256.c states one thing above the enable gate - the config include that defines the
        # gate - and everything else below it. Thus nothing outside the capability compiles. The header sha256.h
        # includes only the config, and opens DECLS inside the gate.
        for rel in sys.argv[2:]:
            p = os.path.join(R, rel.replace("/", os.sep))
            how = shape_file(p)
            if p.endswith(".h") and os.path.exists(p):
                gone = prune_header(p)
                if gone:
                    how += "; dropped unused " + ", ".join(gone)
            print("%-40s %s" % (os.path.basename(rel), how))
        return 0
    if cmd == "pimpl":
        # A module that is already a namespace but reaches its state through an Internal handle.
        import pimpl as P

        hp = os.path.join(R, arg.replace("/", os.sep))
        spec = P.scan(hp)
        print("module %s | ns %s | gate %s | borrow %s" % (spec["module"], spec["ns"], spec["gate"], spec["borrow"]))
        print("entries: " + ", ".join(spec["entries"]))
        # Read every file fully before opening any of them for write: `open(p, "w")` truncates the file when it runs.
        # Thus a read nested inside the write call reads the file it just emptied.
        sp = os.path.join(R, spec["source"].replace("/", os.sep))
        hsrc = io.open(hp, encoding="utf-8").read()
        ssrc = io.open(sp, encoding="utf-8").read()
        hout = P.convert_header(hsrc, spec)
        sout = P.convert_source(ssrc, spec)
        print(HEADER_LABEL, spec["header"])
        emit(hp, hout)
        print(SOURCE_LABEL, spec["source"])
        emit(sp, sout)
        total, files = P.convert_calls(spec, ["src", "test", "examples", "ports", "include"], emit)
        print("call sites: %d" % total)
        for rel, n in files:
            print("   %-70s %d" % (rel, n))
        print("NEXT: state %s in protocore_config.h and sum it into the arena" % spec["borrow"])
        return 0
    if cmd == "unnull":
        # A BORROW IS NEVER NULL: it comes from the arena. Thus `if (!work)` is a dead branch on every call. This
        # removes the DISJUNCT and keeps the rest of the guard. The caller sets an args member, and that member can be
        # null.
        rels = [a for a in sys.argv[2:] if not a.startswith("-")]
        if not rels:
            rels = []
            for dirpath, _, names in os.walk(os.path.join(R, "src")):
                for n in names:
                    if n.endswith(".c"):
                        rels.append(os.path.relpath(os.path.join(dirpath, n), R).replace("\\", "/"))
        total, files, notes = 0, 0, []
        for rel in sorted(rels):
            p = os.path.join(R, rel.replace("/", os.sep))
            src = io.open(p, encoding="utf-8").read()
            if "work" not in src:
                continue
            these = []
            out, n = drop_null_borrow(src, these)
            for x in these:
                notes.append("%s %s" % (rel, x))
            if not n:
                continue
            print("unnull: %-70s %d" % (rel, n))
            emit(p, out)
            total += n
            files += 1
        print("%d branch%s in %d file%s" % (total, "es"[: 2 * (total != 1)], files, "s"[: files != 1]))
        for x in notes:
            print(NOTE_PREFIX + x)
        return 0

    if cmd == "handle":
        # An extern table's calls are indirect and never fold; a static const table's are direct and
        # leave nothing behind. See reshape_handle for the measurement.
        rels = [a for a in sys.argv[2:] if not a.startswith("-")]
        if not rels:
            import shapeaudit as SA

            rels = [r for r in SA.modules(["src"]) if r.endswith(".h")]
        # --batch=N converts at most N modules and stops. A sweep of all modules is one verdict: it builds or it does
        # not, and its errors do not tell WHICH module causes them. In batches, the build after each batch names the
        # module that breaks it. Thus each different shape in the tree comes out as one cause at a time. Examples are a
        # header with two namespaces, an entry with a binding to a bare name, and a macro that writes an operand.
        batch = next((int(a.split("=")[1]) for a in sys.argv[2:] if a.startswith("--batch=")), 0)
        # --skip=N resumes past modules already converted. Thus batches walk the list.
        start = next((int(a.split("=")[1]) for a in sys.argv[2:] if a.startswith("--skip=")), 0)
        roots = ("src", "test", "examples", "include")
        tree = []
        for root in roots:
            base = os.path.join(R, root)
            if not os.path.isdir(base):
                continue
            for dp, _, fns in os.walk(base):
                if ".pio" in dp:
                    continue
                tree += [os.path.join(dp, fn) for fn in fns if fn.endswith((".c", ".h"))]

        # Every `protocore_*` name the tree already declares, read ONCE. A check of each candidate with a new read of
        # the tree costs modules x entries x files reads, and does not finish. Thus the step reads the tree one time
        # here, and each check is a dict lookup.
        declared = {}
        cache = {}
        for p in tree:
            s = io.open(p, encoding="utf-8", errors="replace").read()
            cache[p] = s
            # Only CODE declares a name. From the raw text, this map gets each function that a COMMENT names. The step
            # then skips a module because a sentence about the module names its function.
            pmask = code_mask(s)
            # A TYPE with the same name is also a clash. The header ssh/client/client.h ends a typedef with `}
            # protocore_ssh_client_state;`, and the entry `state` on SshClient gives that name. The header then declares
            # a function where a type must be. Each consumer then fails on `expected specifier-qualifier-list`. A type
            # has no parameter list. Thus a scan for `name(` cannot see it.
            for m in re.finditer(r"^\}\s*(protocore_\w+)\s*;|^typedef\s[^;{]*?\b(protocore_\w+)\s*;", s, re.M):
                if pmask[m.start()]:
                    declared.setdefault(m.group(1) or m.group(2), (p, False))
            for m in re.finditer(r"\b(protocore_\w+)\s*\(([^)]*)\)", s):
                if not pmask[m.start()]:
                    continue
                # A CALL does not reserve a name, but this pattern cannot tell a call from a declaration. Thus the step
                # must not skip a module for a name that nothing declares. For example, a bench main can call a function
                # that is not in src. That call must not take the name from the module that defines it.
                if not is_declaration(s, m.start(), m.end()):
                    continue
                # Record the SHAPE, and not only the name. A declaration that is already `void f(uint8_t *work)` is an
                # entry. Often it is the implementation of this module, which already has the name that the reshape
                # gives it. Thus it is not a clash, and the step does not skip the module for it.
                args = " ".join(m.group(2).split())
                entryish = args == "uint8_t *work"
                declared.setdefault(m.group(1), (p, entryish))

        # REPAIR PASS over modules that are already converted. A batch changes only the modules that it converts. Thus a
        # fix that comes after an earlier batch does not get to the output of that batch. Each run repairs the output of
        # the runs before it. Thus no batch keeps the defects of the tool version that made it.
        repaired = 0
        for p in tree:
            if not p.endswith(".h"):
                continue
            s = cache[p]
            m = re.search(r"^\}\s*(\w+)Vars\s*;", s, re.M)
            if not m or ("extern %sVars %sV;" % (m.group(1), m.group(1))) not in s:
                continue
            robj = m.group(1)
            # BRACE MATCH, and not a non-greedy regex. `typedef struct {.*?} <X>Vars;` starts at the FIRST typedef
            # struct in the file, and takes each struct before the Vars struct. The member list then holds the fields of
            # unrelated types, and not the real operands. The ns_struct_span function uses the same brace match for the
            # same reason.
            rspan = ns_struct_span(s, robj + "Vars")
            if not rspan:
                continue
            rmembers = handle_members([ln for ln in s[rspan[1] : rspan[2]].splitlines() if ln.strip()])
            rns = re.search(r"static const (\w+Ns) %s\b" % re.escape(robj), s)
            if not rns or not rmembers:
                continue
            rptrs = ns_pointer_names("\n".join(cache.values()), rns.group(1))
            if not rptrs:
                continue
            for q in tree:
                out, n = move_ptr_operands(cache[q], robj + "V", rmembers, rptrs)
                if n:
                    cache[q] = out
                    emit(q, out)
                    repaired += n
        if repaired:
            print("repair: %d operand site(s) reached through a namespace pointer" % repaired)

        done, moved, skipped, seen = 0, 0, [], 0
        for rel in rels:
            if batch and done >= batch:
                print("... stopping at --batch=%d; resume with --skip=%d" % (batch, start + seen))
                break
            hp = os.path.join(R, rel.replace("/", os.sep))
            hsrc = io.open(hp, encoding="utf-8").read()
            split = split_handle(hsrc)
            if not split:
                continue
            seen += 1
            if seen <= start:
                continue
            ns, obj, data, entries = split
            # The entry names are the OBJECT's, not the file's. protocol.h publishes ConnPool. Thus
            # its entries are protocore_conn_pool_*; naming them protocore_protocol_* declared
            # symbols nothing defines and left every consumer unlinkable.
            mod = snake(obj)
            # The sibling .c of the header does not always define the table. The header tls.h declares TlsConnection,
            # and handshake.c defines it. A change to tls.c alone leaves the old non-const definition, and the header
            # then says static const.
            tabledef = re.compile(r"^[ \t]*%s[ \t]+%s[ \t]*=[ \t]*\{" % (re.escape(ns), re.escape(obj)), re.M)
            cp = hp[:-2] + ".c"
            # A module need not have a sibling .c AT ALL. The header proto_handler.h publishes Protocols, and session.c
            # defines it, and there is no proto_handler.c. Thus this search runs before the check for the sibling file.
            # If no file defines the table, there is nothing to convert, and the step skips the module.
            if not (os.path.exists(cp) and tabledef.search(io.open(cp, encoding="utf-8").read())):
                cp = next((p for p in tree if p.endswith(".c") and tabledef.search(cache.get(p, ""))), None)
                if not cp:
                    continue
            csrc = io.open(cp, encoding="utf-8").read()
            # `protocore_<mod>_<entry>` is not always free. The module net_addr already publishes
            # protocore_net_addr_to_ip(const protocore_net_ip *, protocore_ip *) as an ordinary function. An entry with
            # that name gives a conflict of types one time for each consumer. The step REPORTS a name that is in use,
            # and skips the module. It does not rename the entry, because a caller then must learn a new name.
            taken = []
            for e in entries:
                f = PUBLIC_NAME_FORMAT % (mod, e)
                found = declared.get(f)
                if not found:
                    continue
                where, entryish = found
                # A declaration with the SAME shape that is already there is not a clash. It is an entry, and in the
                # files of this module it is the implementation that already has the name of the reshape. Thus the
                # rename changes nothing.
                if entryish and where in (hp, cp):
                    continue
                # The OWN header of the module still counts when the shape differs. The module net_addr publishes
                # protocore_net_addr_to_ip(const protocore_net_ip *, protocore_ip *) in net_addr.h. An entry with the
                # name `to_ip` gives that same name. If the check excludes hp/cp, each consumer gets a conflict of
                # types.
                taken.append("%s (in %s)" % (f, os.path.relpath(where, R).replace("\\", "/")))
            if taken:
                print("SKIPPED %-50s name already taken: %s" % (rel, "; ".join(taken[:2])))
                skipped.append(rel)
                continue
            try:
                hout, cout, objv, members = reshape_handle(hsrc, csrc, mod, ns, obj, data, entries)
            except ValueError as ex:
                print("SKIPPED %-50s %s" % (rel, ex))
                skipped.append(rel)
                continue
            # Each name with a `<Ns> *p` declaration, in any file. Thus the step can find each `p->operand` use. The
            # header session.h declares WorkerNs *workers, and protocore.c gets to the operands through it. The
            # declaration and the use are in different files.
            ptr_names = ns_pointer_names("\n".join(cache.values()), ns)
            cout, own = move_operands(cout, obj, objv, members)
            cout, ownp = move_ptr_operands(cout, objv, members, ptr_names)
            own += ownp
            # A local alias of the table must follow the operands that it gets to.
            cout, _, refused = move_alias(cout, ns, obj, obj + "Vars", objv)
            for r in refused:
                print("   NOTE %s: alias `%s` calls an entry AND reads an operand; split it by hand" % (rel, r))
            # The OWN header of the module also has operand sites, outside the Ns struct. The header log.h sets
            # Log.frame.level inside the PROTOCORE_LOG_EMIT macro. The header preempt_queue.h gets to PreemptQueue.lane
            # from an inline. If only the .c and the tree move, those sites point at the const table.
            hout, hown = move_operands(hout, obj, objv, members)
            own += hown
            # A caller writing an operand moves with it, or it writes the const table and will not
            # compile. The header and its call sites HAVE to land together.
            total, files = 0, []
            for p in tree:
                if p in (hp, cp):
                    continue
                s = cache[p]
                if obj + "." not in s:
                    continue
                out, n = move_operands(s, obj, objv, members)
                # A pointer to this namespace reaches the operands too, and they moved.
                out, n2 = move_ptr_operands(out, objv, members, ptr_names)
                n += n2
                if n:
                    files.append((p, out))
                    cache[p] = out  # the next module reads what this one wrote, not the file on disk
                    total += n
            print(
                "handle: %-56s %s -> %s  entries=%d operands=%d(+%d own)" % (rel, obj, objv, len(entries), total, own)
            )
            emit(hp, hout)
            emit(cp, cout)
            # The OWN files of the module also go back into the cache. Without this, a later module reads the old
            # original of the .c of this module, and moves its own operands in that copy. It then writes that copy back,
            # and this reshape goes out. The result is many "has no member named" errors in modules that the step
            # converted correctly.
            cache[hp] = hout
            cache[cp] = cout
            for p, out in files:
                emit(p, out)
            done += 1
            moved += total + own
        print(
            "%d module%s, %d operand site%s, %d skipped"
            % (done, "s"[: done != 1], moved, "s"[: moved != 1], len(skipped))
        )
        return 0

    if cmd == "align":
        # State, per region reached through a cast, that its OFFSET is a multiple of the alignment the cast requires.
        # The arena aligns the base up to PROTOCORE_ARENA_MAX_ALIGN. Thus the offset alone decides the alignment, and it
        # is a compile-time constant. Thus a static_assert checks it, and no runtime branch does. The size assert in
        # each file bounds the far end of the chain, but not the start of each region. One odd-sized region early in the
        # chain makes each later cast misaligned, and the total still fits.
        #
        # An assert that fails shows a correct result: a misalignment that is in the code and has no other diagnostic.
        import shapeaudit as SA

        rels = sys.argv[2:] or [r for r in SA.modules(["src"]) if r.endswith(".h")]
        rels = [r for r in rels if not r.startswith("-")]
        touched = 0
        for rel in rels:
            try:
                _, _, c = SA.design_of(rel)
            except Exception as ex:
                print("   SKIPPED %s (%s)" % (rel, ex))
                continue
            if not c or not c["cast_regions_unaligned"]:
                continue
            cp = os.path.join(R, rel.replace("/", os.sep))[:-2] + ".c"
            src = io.open(cp, encoding="utf-8").read()
            out = insert_align_asserts(src, c["cast_regions_unaligned"])
            if out == src:
                print("   no anchor to insert after: %s" % rel)
                continue
            print("align:", rel, "->", ", ".join(c["cast_regions_unaligned"]))
            emit(cp, out)
            touched += 1
        print("%d module%s" % (touched, "s"[: touched != 1]))
        return 0

    if cmd == "funnel":
        # A module from an earlier conversion can have the names of the funnel, but not the funnel itself. This moves
        # its file-static context into the borrow, and does not run the whole conversion again.
        p = os.path.join(R, arg.replace("/", os.sep))
        module = os.path.basename(p)[:-2]
        borrow = sys.argv[3] if len(sys.argv) > 3 else PROTOCORE_BORROW_FORMAT % module.upper()
        notes = []
        src = io.open(p, encoding="utf-8").read()
        out = funnel(src, module, borrow, notes)
        if out == src:
            print("unchanged:", arg)
        else:
            print("funnelled:", arg, "->", borrow)
            emit(p, out)
        for x in dict.fromkeys(notes):  # one line per distinct note: a rescan re-reports each skip
            print(NOTE_MARK, x)
        return 0
    if cmd == "scan":
        # A module already on the Ns shape has no flat declarations to read. Thus the step scans it as the shape that it
        # has, and does not return an empty spec.
        hp = os.path.join(R, arg.replace("/", os.sep))
        text = io.open(hp, encoding="utf-8").read()
        is_ns = re.search(r"^\s*extern\s+(?:const\s+)?\w+Ns\s+\w+\s*;", text, re.M) and not GOLDEN_ENTRY.search(text)
        # A table DEFINED in the header - `static const <X>Ns <obj> = {...}` - is a namespace too,
        # and rawmemcpy is one: fourteen entries, no extern. Without this it fell to the flat scan,
        # which reads its single non-inline prototype and answers with a one-entry spec.
        is_static_ns = re.search(r"^\s*static\s+(?:const\s+)?\w+Ns\s+\w+\b", text, re.M) and VTABLE_ENTRY.search(text)
        if is_static_ns and not is_ns:
            spec = scan_vtable(hp)
        elif not is_ns:
            spec = scan(hp)
        elif ns_entries(text):
            spec = scan_ns(hp)  # the `struct <X>Internal *ctx` shape
        elif VTABLE_ENTRY.search(text):
            spec = scan_vtable(hp)  # a plain function-pointer table
        else:
            spec = scan_ns(hp)
        print(json.dumps(spec, indent=2))
        return 0
    if cmd == "gen":
        spec = json.load(io.open(arg, encoding="utf-8"))
        # A module already on the Ns shape keeps its args and results and changes only what the
        # entries take. Thus it goes down its own path and not through the flat rebuild.
        if spec.get("from") == "ns":
            notes = gen_ns(spec)
            for x in notes:
                print("   ", x)
            # A refused module is still on the old shape. Thus, after a rewrite of its call sites, each caller gives a
            # borrow to entries that do not take one.
            if any(x.startswith("REFUSED:") for x in notes):
                return 1
            print(CALL_SITES_LABEL)
            total, skipped = rewrite_ns_calls(spec)
            for rel, line, why in skipped:
                print(SKIPPED_FORMAT % (rel, line, why))
            print("   total:", total)
            if spec.get("owns_state"):
                print("NEXT: state %s in protocore_config.h and sum it into the arena" % spec["borrow"])
            return 0
        # The object has the name of the module. If a public type of the module has that name too, `EdgeFetch f;` means
        # the namespace, and not the type. The step finds it here, because the build shows the collision only as many
        # unrelated syntax errors at the call sites.
        own = set()
        for t in spec.get("types", []):
            name = type_name(t, pointer_form=False)
            if name:
                own.add(name)
        if spec["object"] in own:
            print(
                "REFUSED: %s names both this module's public type and the namespace object.\n"
                '  Set "object" in the spec to a name the module does not already define.' % spec["object"]
            )
            return 1
        # The definition of an entry is `static void <module>_<entry>(uint8_t *work)`. A private helper that already has
        # that name becomes a second definition with a different signature. For example, json.c then has both `static
        # void json_put_raw(protocore_json_writer *, const char *)` and `static void json_put_raw(uint8_t *)`.
        csrc = io.open(os.path.join(R, spec["source"].replace("/", os.sep)), encoding="utf-8").read()
        taken = []
        for e in spec["entries"]:
            name = "%s_%s" % (spec["module"], e["entry"])
            if name in (x["flat"] for x in spec["entries"]) or name == e.get("impl"):
                continue  # the module's own function, which this pass is renaming
            if re.search(r"^\s*static\s[^;{]*\b%s\s*\([^)]*\)\s*\n?\s*\{" % re.escape(name), csrc, re.M):
                taken.append(name)
        if taken:
            print(
                "REFUSED: %s already defines %s as a private helper, and that is the name the\n"
                "  entry would take. Rename the helper in the .c first, then re-run."
                % (spec["source"], ", ".join(taken))
            )
            return 1
        # Every entry takes `uint8_t *work`. Thus a parameter that already has that name gets a second declaration
        # inside the entry that reads it from the args member.
        clash = sorted({p["name"] for e in spec["entries"] for p in e["params"] if p["name"] == "work"})
        if clash:
            print(
                "REFUSED: this module has a parameter named `work`, and `work` is the borrow that each\n"
                "  entry takes. Rename that parameter in the header and the .c first, then run again."
            )
            return 1
        # What a call site passes as the borrow. A module that owns state hands out its own span;
        # one that owns none never reads the pointer. Thus its callers keep a nominal buffer.
        if spec.get("owns_state", True):
            spec.setdefault("span", SPAN_CALL_FORMAT % spec["module"])
        else:
            spec.setdefault("span", WORK_NAME_FORMAT % spec["module"])
        hp = os.path.join(R, spec["header"].replace("/", os.sep))
        original = io.open(hp, encoding="utf-8").read()
        require_gate(spec)
        # The step reports an entry with a definition on only ONE arm, and does not put a gate on it. Host builds each
        # capability and runs each test. Thus a member that the host cannot see is a test that cannot run. The fix is a
        # real host arm for the other one, and not a smaller namespace.
        for name, arm in entry_arms(spec).items():
            print("   NOTE %s is defined only under `%s`; give the other arm a real definition" % (name, arm))
        print(HEADER_LABEL, spec["header"])
        regenerated = gen_header(spec, original)
        for name in dropped_names(spec, original, regenerated):
            print("   NOTE dropped from the header: %s" % name)
        for tag in dropped_tag_decls(original, regenerated):
            print("   NOTE the forward declaration of `%s` went, and the new header still names it" % tag)
        for name in gutted_macros(original, regenerated):
            print("   NOTE `%s` kept its name and lost its body - it now expands to nothing" % name)
        emit(hp, regenerated)
        print(SOURCE_LABEL, spec["source"])
        notes = restructure_source(spec)
        for x in dict.fromkeys(notes):  # one line per distinct note: a rescan re-reports each skip
            print(NOTE_MARK, x)
        print(CALL_SITES_LABEL)
        total, skipped = rewrite_calls(spec)
        print("   total:", total)
        # A successful rewrite restarts the scan. Thus the step finds a refused site again on each pass. Report each one
        # once.
        for rel, ln, why in sorted(set(skipped)):
            print(SKIPPED_FORMAT % (rel, ln, why))
        if spec.get("owns_state", True):
            print("NEXT: state %s in protocore_config.h and sum it into the arena, then" % spec["borrow"])
            print(
                "      add the pool the span comes from to every env that builds this module:\n"
                "      harness.py env update <env> --src mmgr/%s.c mmgr/span.c mmgr/arena.c"
                % spec.get("pool", "secure")
            )
        else:
            print("NEXT: nothing - this module holds no state, and thus it carves no borrow")
        for suite in spec.get("suites", []) if not DRY else []:
            r = subprocess.run(
                [sys.executable, os.path.join(R, "test", "harness.py"), "runners", "gen", suite],
                cwd=R,
                capture_output=True,
                text=True,
            )
            print("   runner:", (r.stdout or r.stderr).strip())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
