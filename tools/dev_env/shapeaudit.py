"""The design of a module, as the file shows it, and where it diverges from the design of the golden.

This file does not describe the golden. It PARSES it: sha256.h and sha256.c go through the same reader as every target,
and the result is the reference. A change to the golden moves every target with it. Thus no axis list in this file can
become stale against the module that it describes.

```
  shapeaudit.py design <module.h>        the design this file HAS, as JSON
  shapeaudit.py diff   <module.h> ...    where it diverges from the golden's
  shapeaudit.py families [root ...]      every module grouped by the divergence it shares
```

WHY A SEQUENCE AND NOT A CHECKLIST. A checklist says that an element is present. It cannot say that the config include
is above the enable gate, and the gate exists for that order. Thus a design is the ORDERED run of top-level constructs.
Each has a label of a kind that the reader can name, with no knowledge of the module. The design also has the traits
that survive a rename.

WHY THE READER SUBSTITUTES THE NAMES. The design of sha256 says `extern Sha256Ns Sha256;`, and that of dnp3 says `extern
Dnp3Ns Dnp3;`. Those are the same design. The reader learns the identity of each file: module, object, gate, guard,
borrow. It writes the identity of the target into the golden before the compare. Thus the rest is real divergence, and
not the name of the module.
"""

import io, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from codemask import code_mask

CONVERT_FUNNEL = "convert funnel"
CONVERT_GEN = "convert gen"
CONVERT_SHAPE = "convert shape"
WHOLE_WORD_PATTERN = "\\b%s\\b"

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOLDEN = "src/crypto/hash/sha256/sha256.h"


# --- identity ---------------------------------------------------------------


COND = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b([^\n]*)$", re.M)
# Only these open a module. A capability is an ARM inside one. A build can turn the whole module off, and
# PROTOCORE_HAS_BUS is a question about the board. Only ENABLE opens a module. gen_modules.py matches
# PROTOCORE_ENABLE_\w+ when it reads the gate of a module from its source. Thus a gate of another form is not visible to
# CMake.
#
# A PROTOCORE_NEED_ form names an undefined macro. That macro is 0, and it empties the file. Thus the reader does not
# take such a form as a gate, because that reads a mistake as a design.
GATE_MACRO = re.compile(r"^\(?\s*(PROTOCORE_ENABLE_\w+)")


def module_gate(text):
    """The `#if` that wraps the file's whole body, or "" if nothing does.

    NOT the first PROTOCORE_* conditional in the file. The first one in protocol.h is `#if
    PROTOCORE_ENABLE_OBSERVABILITY`, around a single struct in the middle of the header. If the reader takes that as the
    gate, the shape pass moves it to the top, with the includes under it. The header then declares ConnState, TcpEvt and
    the rest only with observability on. The translation units that need them then fail, and the failure names the
    types, and not the gate.

    Thus the reader finds the gate by its STRUCTURE. It is the conditional whose `#endif` has only whitespace, comments,
    and the `#endif` of the include guard after it. An arm that closes in the middle of the file does not wrap the body.
    Thus it is not a gate, in each form.
    """
    stack, spans = [], []
    for m in COND.finditer(text):
        if m.group(1) == "endif":
            if stack:
                a, expr = stack.pop()
                spans.append({"open": a, "close": m.start(), "end": m.end(), "expr": expr, "depth": len(stack)})
        else:
            stack.append((m.start(), m.group(2).strip()))
    if not spans:
        return ""
    # The include guard, if there is one: the outermost span, opened by `#ifndef <NAME>_H`.
    guard_end = len(text)
    outer = [s for s in spans if s["depth"] == 0]
    if outer:
        last = max(outer, key=lambda s: s["end"])
        # Its `#endif`, and not its `#if`. A measure to the OPENING of the guard makes every slice below empty and
        # reversed. An empty string matches "nothing but whitespace". The first PROTOCORE_ENABLE_* in the file then
        # comes back as the gate, and this function exists to replace that guess.
        if re.match(r"^\w+_H\b", last["expr"]) and re.search(
            r"^[ \t]*#[ \t]*ifndef\b", text[last["open"] : last["open"] + 40], re.M
        ):
            guard_end = last["close"]
    for s in sorted(spans, key=lambda s: s["open"]):
        g = GATE_MACRO.match(s["expr"])
        if not g:
            continue
        # Nothing but blank lines and comments between its `#endif` and the end of the body.
        rest = text[s["end"] : guard_end] if guard_end < len(text) else text[s["end"] :]
        # The step removes the comments and strips the rest, and does not match one pattern. The single-pattern form
        # `(?:\s|/\*.*?\*/|//[^\n]*)*` is a quantified alternation of quantifiers. On the kilobyte of text after a
        # mid-file `#endif`, it backtracks for so long that it looks like a hang. Then the tree audit does not end.
        rest = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", rest, flags=re.S))
        # EMBED_END_DECLS is not body. The golden opens DECLS INSIDE the gate, and eleven headers - cbor, protobuf,
        # x509, tls, telnet, mnt among them - open it outside. Thus their gate closes with `EMBED_END_DECLS` still
        # to come. A count of that as body says that those modules have no gate. That is wrong for two reasons. The
        # header gates its declarations, and CMake gates the module, because gen_modules reads the gate from the .c.
        #
        # The DECLS order IS a divergence from the golden, and `decls wrapped` is the check that owns it.
        rest = re.sub(r"\bEMBED_(?:BEGIN|END)_DECLS\b", "", rest)
        if not rest.strip():
            return g.group(1)
    return ""


CONFIG_HEADERS = (
    "src/protocore_config.h",
    "src/config/memory_sizing/buffer_sizing.h",
    "src/config/features/feature_dependency_en.h",
    "src/config/features/feature_en_error.h",
)
_ENABLE_FLAGS = None


def enable_flags():
    """Every PROTOCORE_ENABLE_* the config declares, read once."""
    global _ENABLE_FLAGS
    if _ENABLE_FLAGS is None:
        text = ""
        for rel in CONFIG_HEADERS:
            p = os.path.join(R, rel.replace("/", os.sep))
            if os.path.exists(p):
                text += io.open(p, encoding="utf-8", errors="replace").read()
        _ENABLE_FLAGS = set(re.findall(r"PROTOCORE_ENABLE_\w+", text))
    return _ENABLE_FLAGS


def own_flag_of(hpath):
    """The PROTOCORE_ENABLE_* named after this module, or "" when the config declares none.

    The property is not if a module CAN have a gate. It is if the build has a flag for that gate. The arena, span,
    physical and the mount registry have none, because every build links that substrate. For them, `guarded` asks about
    an enable gate that does not exist. The n/a answer is for that case.

    The step tries both forms, because a module has the name of its file or of its directory. This reports too much, and
    not too little. ssh/auth matches PROTOCORE_ENABLE_AUTH of HTTP by its basename alone. Thus the check asks it a
    question that it has no flag for. A check that fires by error is a finding to dismiss. A check that goes n/a by
    error is a defect that nothing shows.
    """
    flags = enable_flags()
    base = os.path.basename(hpath)[:-2]
    parent = os.path.basename(os.path.dirname(hpath))
    for name in ("PROTOCORE_ENABLE_" + base.upper(), "PROTOCORE_ENABLE_" + parent.upper()):
        if name in flags:
            return name
    return ""


def identity(htext, ctext, hpath):
    """The names this module calls itself by, read off the pair.

    All else compares after the substitution of these. Thus a wrong one here shows as a whole file of false divergence,
    and not as a small one.
    """
    mod = os.path.basename(hpath)[:-2]
    ident = {"module": mod, "own_flag": own_flag_of(hpath)}
    m = re.search(r"^\s*#\s*ifndef\s+(\w+)", htext, re.M)
    ident["guard"] = m.group(1) if m else ""
    # A header with no gate of its own leaves the gate to its source. The golden sha256 pair has that shape.
    ident["gate"] = module_gate(htext) or module_gate(ctext)
    # The object that the module publishes. Read the TABLE first. It is a `PROTOCORE_NS <X>Ns <X>` or a
    # `static const <X>Ns <X>` in the header, and the only `extern` is the operands. Thus the extern form gives
    # ("Sha256Vars", "Sha256V"). A substitution of that wrong pair into the golden marks whole files divergent on a name.
    #
    # The extern form is still correct for a module that does not have the reshape. Thus the step reads each form, and
    # anchors each on `Ns`.
    m = re.search(r"^\s*(?:PROTOCORE_NS|static\s+const)\s+(\w+Ns)\s+(\w+)\b", htext, re.M) or re.search(
        r"^\s*extern\s+(?:const\s+)?(\w+Ns)\s+(\w+)\s*;", htext, re.M
    )
    ident["ns"], ident["object"] = (m.group(1), m.group(2)) if m else ("", "")
    m = re.search(r"\b(PROTOCORE_\w+_BORROW)\b", htext + ctext)
    ident["borrow"] = m.group(1) if m else ""
    return ident


def substitute(text, src, dst):
    """The golden's text with its identity rewritten into the target's.

    Longest first. The step must replace PROTOCORE_SHA256_BORROW before SHA256. If not, it rewrites the tail of it in
    place, and the token is then not a token.
    """
    pairs = [(src[k], dst[k]) for k in ("borrow", "gate", "guard", "ns", "object", "module") if src.get(k)]
    pairs += [(src["module"].upper(), dst["module"].upper())]
    for a, b in sorted(pairs, key=lambda p: -len(p[0])):
        if a and b:
            text = re.sub(WHOLE_WORD_PATTERN % re.escape(a), b, text)
    return text


# --- the reader -------------------------------------------------------------

# The kind of a top-level construct. The reader can decide every name here from the text alone. No name has "sha256" in
# it, and no name tells which module must have it.
DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w+)", re.M)


def _blank_noncode(s):
    """s with comment and literal bytes turned to spaces, newlines kept so offsets and lines hold."""
    m = code_mask(s)
    return "".join(c if (m[i] or c == "\n") else " " for i, c in enumerate(s))


def _comment_runs(s):
    """(start, end, text) for every comment in s. Thus a doc block is an element. It is not a gap."""
    m, out, i, n = code_mask(s), [], 0, len(s)
    while i < n:
        if m[i] or s[i] == "\n":
            i += 1
            continue
        if s[i] in "\"'":  # a literal, not a comment
            i += 1
            continue
        j = i
        while j < n and (not m[j] or s[j] in " \t\r\n"):
            j += 1
        k = j  # trailing whitespace is not part of the comment
        while k > i and s[k - 1] in " \t\r\n":
            k -= 1
        out.append((i, k, s[i:k]))
        i = j
    return out


TYPEDEF = re.compile(r"\btypedef\s+(struct|enum|union)\b", re.M)
FUNC_DEF = re.compile(r"(?P<head>^[A-Za-z_][^;{}#]*?)\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^;{}]*)\)\s*\{", re.M)
FUNC_DECL = re.compile(r"(?P<head>^[A-Za-z_][^;{}#]*?)\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^;{}]*)\)\s*;", re.M)
EXTERN_HEAD = re.compile(r"^\s*extern\s+", re.M)
EXTERN_BODY = re.compile(r"[\w\s*]*")
EXTERN_TAIL = re.compile(r"(?:\[[^\]]*\])?\s*;")


def word_start(text):
    """Where the word at the end of text starts, or len(text) when text does not end in a word character."""
    n = len(text)
    while n > 0 and (text[n - 1].isalnum() or text[n - 1] == "_"):
        n -= 1
    return n


def externs(code):
    """(start, type, name) of each `extern type name;` of code, with an optional array suffix.

    The type is words, space and `*`, and space comes between it and the name.
    """
    found, at = [], 0
    for head in EXTERN_HEAD.finditer(code):
        body = EXTERN_BODY.match(code, head.end())
        tail = EXTERN_TAIL.match(code, body.end()) if head.start() >= at else None
        text = body.group(0).rstrip()
        cut = word_start(text)
        lead = text[:cut]
        if tail and cut < len(text) and lead[-1:].isspace() and lead.strip():
            found.append((head.start(), lead.rstrip(), text[cut:]))
            at = tail.end()
    return found


# An object at file scope. `;` as well as `=`, and a pointer run before the name.
#
# The pattern does not need an initializer. With that need, `no file statics` cannot see the declaration that it exists
# to find. `static uint8_t mnt_work[16];` reserves sixteen bytes of .bss, and has no `=`. Such a static is a stand-in
# borrow for an entry that does not read its borrow.
#
# The indent keeps this off locals and struct members. `^` with re.M anchors at a line start, and both of those have an
# indent. The span step skips each item at column 0 inside a record. The name step skips a type that is a keyword.
OBJDEF = re.compile(
    r"^(?P<qual>(?:static\s+|const\s+|volatile\s+)*)(?P<type>\w+)\s+(?P<ptr>\*+\s*)?"
    r"(?P<name>\w+)\s*(?P<arr>\[[^\]]*\])?\s*(?:=|;)",
    re.M,
)
STATIC_ASSERT = re.compile(r"\bstatic_assert\s*\(", re.M)
# The borrow tested against null, in any position. `pre` captures the text before the identifier. Thus the step tells a
# `->work` / `.work` struct member apart from the borrow itself.
#
# A namespace through ANOTHER module. Not only two dots: the golden itself writes `Sha256V.update_args.len`, and so does
# every converted module. An operand record is a member of the Vars object. Thus a read of a field of it IS a single
# hop.
#
# The second hop goes THROUGH a Vars member to another place. There are exactly two forms of it. One dereferences a
# pointer in a Vars member (`SessionV.workers->pump`). The other reaches a second Vars object inside the first
# (`SessionV.WorkersV.pump`). This names both, and not a plain `.field` second hop.
#
# A match of every two-dot chain reports modules for ordinary operand reads. The reader of this file exists to prevent
# such false divergence at scale.
DEEP_NS_ACCESS = re.compile(r"\b(?P<head>\w+V)\s*\.\s*(?P<mid>\w+)(?:\s*->\s*|(?<=V)\s*\.\s*)(?P<tail>\w+)\b")

# The table that the header publishes. Only the head. The step MATCHES the brace, and does not scan to the first `}`. If
# not, a value with its own braces cuts the initializer short, and every member past it reads as unbound.
HANDLE_TABLE = re.compile(r"(?:PROTOCORE_NS|static\s+const)\s+(?P<ns>\w+)\s+(?P<obj>\w+)(?:[^\w=;][^=;]*)?=\s*\{")

# A call that gives NULL where a borrow goes: `X.entry(NULL)`. The only argument of an entry is the borrow. Thus a null
# there contradicts the guarantee of the arena.
NULL_BORROW_ARG = re.compile(r"\b[A-Za-z_]\w*\s*\.\s*[a-z_]\w*\s*\(\s*(?:NULL|nullptr)\s*\)")

NULL_BORROW_CMP = re.compile(r"(?P<pre>[-.>\w]{0,2})\bwork\s*(?:==|!=)\s*(?:NULL|0|nullptr)\b")
NULL_BORROW_NOT = re.compile(r"!\s*(?P<pre>[-.>]{0,2})\bwork\b\s*(?=[)&|])")

KEYWORD = ("typedef", "return", "if", "while", "for", "switch", "else", "do", "sizeof", "case")


_NS_PTR_MEMBERS = None


def ns_pointer_members():
    """`(VarsObject, member)` for every Vars member declared as another module's `<Y>Ns *`.

    The step reads it across the tree, and keeps it in a cache, because the fact is never in the file that needs it.
    Some modules write `SessionV.proto->add(...)`. Only `ProtoRegistryNs *proto;` in session.h makes that a namespace
    access, and not a pointer read.

    The key is the PAIR, and not the member name. `conn` is a `ConnPoolNs *` in one module and a `ClientConn *` in
    another. A match by name alone turns the second into a compile error.
    """
    global _NS_PTR_MEMBERS
    if _NS_PTR_MEMBERS is not None:
        return _NS_PTR_MEMBERS
    _NS_PTR_MEMBERS = set()
    for root, _dirs, files in os.walk(os.path.join(R, "src")):
        for f in files:
            if not f.endswith(".h"):
                continue
            try:
                text = io.open(os.path.join(root, f), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            code = _blank_noncode(text)
            # The published object of each Vars TYPE. Thus the step can key a member to the name that the file writes.
            obj_of = dict(re.findall(r"^\s*extern\s+(\w+Vars)\s+(\w+)\s*;", code, re.M))
            if not obj_of:
                continue
            # Every `typedef struct { ... } <name>;` in the file, by BRACE MATCH. A non-greedy regex from `typedef
            # struct` to `} <name>;` starts at the FIRST struct in the file. It then takes the structs between them. The
            # members of a whole file then read as those of one struct.
            for d in re.finditer(r"typedef\s+struct\b[^{;]*\{", code):
                open_at = code.index("{", d.end() - 1)
                end = _close_brace(code, open_at)
                tail = re.match(r"\s*(\w+)\s*;", code[end:])
                if not tail or tail.group(1) not in obj_of:
                    continue
                obj = obj_of[tail.group(1)]
                for mm in re.finditer(r"\b\w+Ns\s*\*\s*(?:const\s+)?(\w+)\s*[;\[]", code[open_at + 1 : end - 1]):
                    _NS_PTR_MEMBERS.add((obj, mm.group(1)))
    return _NS_PTR_MEMBERS


def _top_level_split(s):
    """`s` split on the commas that separate initializer values, but not on nested commas."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(s):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(s[start:i])
            start = i + 1
    out.append(s[start:])
    return out


def _close_brace(s, at):
    """Index just past the '}' matching the '{' at `at`, on blanked text."""
    depth, i = 0, at
    while i < len(s):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(s)


def close_paren(s, at):
    """Index just past the ')' matching the '(' at `at`, on blanked text."""
    depth, i = 0, at
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(s)


def read_design(path):
    """The ordered design of one file: a list of {kind, ...} elements, in the order they appear."""
    raw = io.open(path, encoding="utf-8").read()
    code = _blank_noncode(raw)
    els = []

    def at(pos):
        return raw.count("\n", 0, pos) + 1

    def take(start, kind, **kw):
        d = {"kind": kind, "line": at(start)}
        d.update(kw)
        els.append((start, d))

    # Comments first. The license run and the @file block are constructs of their own. Every other comment is prose that
    # a construct carries, and it is not a construct.
    for a, b, txt in _comment_runs(raw):
        low = txt.lower()
        if "spdx-license-identifier" in low:
            take(a, "license")
        elif "@file" in txt:
            take(a, "filedoc", tags=sorted(set(re.findall(r"@(\w+)", txt))))
        elif re.search(r"\b\w+_BORROW\b", txt):
            take(a, "borrow_note")

    for m in DIRECTIVE.finditer(code):
        line_end = code.find("\n", m.end())
        line_end = len(code) if line_end < 0 else line_end
        word, rest = m.group(1), code[m.end() : line_end].strip()
        s = m.start()
        if word == "include":
            # From the RAW text, and not from the masked text. The mask blanks string literals with the comments. Thus
            # the path in `code` is a run of spaces, and every include records its path as "". The checks that read
            # these compare the lists to each other. A list of empty strings is equal to another such list. Thus
            # `includes placed` then reads only a count, and does not name the config.
            m2 = re.match(r"\s*#\s*include\s*(?:\"([^\"]*)\"|<([^>]*)>)", raw[s:line_end])
            take(
                s,
                "include",
                path=((m2.group(1) or m2.group(2)) if m2 else rest.strip('"<>')).strip(),
                system=bool(m2 and m2.group(2) is not None),
            )
        elif word == "ifndef" and re.match(r"^\w+_H$", rest):
            take(s, "guard_open", name=rest)
        elif word == "define":
            nm = re.match(r"(\w+)", rest)
            nm = nm.group(1) if nm else ""
            tail = rest[len(nm) :]
            fn = bool(re.match(r"\(", tail))
            body = (tail[close_paren(tail, 0) :] if fn else tail).strip()
            take(s, "define", name=nm, fn=fn, empty=body in ("", "\\"), body=body)
        elif word in ("if", "ifdef"):
            take(s, "cond_open", expr=rest)
        elif word == "elif":
            take(s, "cond_elif", expr=rest)
        elif word == "else":
            take(s, "cond_else")
        elif word == "endif":
            take(s, "cond_close")
        elif word in ("error", "warning", "pragma"):
            take(s, word, expr=rest)

    # BEGIN/END_DECLS and the attribute macros are bare identifiers, and not directives.
    for m in re.finditer(r"^[ \t]*(EMBED_BEGIN_DECLS|EMBED_END_DECLS)[ \t]*$", code, re.M):
        take(m.start(), "decls_open" if "BEGIN" in m.group(1) else "decls_close")
    for m in re.finditer(r"^[ \t]*(PROTOCORE_\w+_HOT|PROTOCORE_\w+_ATTR)[ \t]*$", code, re.M):
        take(m.start(), "attribute", name=m.group(1))

    # The step reads the members of a record as its members, and never as top-level constructs. A function-pointer
    # member has the shape of a prototype. A member with an initializer has the shape of an object.
    spans = []
    for m in TYPEDEF.finditer(code):
        brace = code.find("{", m.start())
        semi = code.find(";", m.start())
        if brace == -1 or (semi != -1 and semi < brace):  # typedef of an existing type
            take(m.start(), "typedef_alias")
            continue
        end = _close_brace(code, brace)
        close = code.find(";", end)
        spans.append((m.start(), close + 1))
        tag = code[end:close].rstrip() if close >= end else ""
        nm = tag[word_start(tag) :]
        take(
            m.start(),
            "record",
            form=m.group(1),
            name=nm,
            role=_role(nm),
            members=_members(code[brace + 1 : end - 1], m.group(1)),
        )

    # static_assert is a declaration that ends in ';'. Thus it matches the shape of a prototype exactly. This step
    # claims its span, and every later reader steps over it. Without that, `static_assert(SHA256_OFF_STATE +
    # sizeof(uint32_t) * 8 <= ..., "...")` of sha256 reads as a function with the name `sizeof`. The golden then
    # diverges from itself.
    for m in STATIC_ASSERT.finditer(code):
        end = code.find(";", close_paren(code, code.index("(", m.end() - 1)))
        end = len(code) if end == -1 else end + 1
        spans.append((m.start(), end))
        take(
            m.start(),
            "static_assert",
            cites_borrow=bool(re.search(r"\w_BORROW", code[m.start() : end])),
            text=" ".join(code[m.start() : end].split()),
        )

    # Functions: definitions first, then the declarations that are not inside one.
    for m in FUNC_DEF.finditer(code):
        if any(a <= m.start() < b for a, b in spans):
            continue
        head = m.group("head")
        if re.search(r"\b(%s)\b" % "|".join(KEYWORD), head):
            continue
        brace = code.index("{", m.end() - 1)
        end = _close_brace(code, brace)
        spans.append((m.start(), end))
        take(
            m.start(),
            "function",
            name=m.group("name"),
            static="static" in head,
            inline="inline" in head,
            params=_params(m.group("params")),
            ret=_ret(head),
            locals=_local_arrays(code[brace:end], raw[brace:end]),
        )
    for m in FUNC_DECL.finditer(code):
        if any(a <= m.start() < b for a, b in spans):
            continue
        if re.search(r"\b(%s)\b" % "|".join(KEYWORD), m.group("head")):
            continue
        take(m.start(), "prototype", name=m.group("name"), params=_params(m.group("params")), ret=_ret(m.group("head")))

    # A test of the BORROW against null, in each place. Not only in an `if` condition. A form such as `Euromap77.ok =
    # work != NULL;` makes the whole success criterion of the entry a condition that is always true. An if-shaped search
    # does not see it.
    #
    # A `work` reached through `->` or `.` is a struct member that happens to carry the name. It is
    # not the borrow, it can legitimately be null, and ssh transport has two of them.
    for m in NULL_BORROW_ARG.finditer(code):
        take(m.start(), "null_borrow_arg", text=" ".join(m.group(0).split()))

    tests = sorted([*NULL_BORROW_CMP.finditer(code), *NULL_BORROW_NOT.finditer(code)], key=lambda t: t.start())
    for m in tests:
        pre = m.group("pre") or ""
        if pre.strip().endswith((">", ".")):
            continue
        take(m.start(), "null_borrow_test", text=" ".join(m.group(0).split()))

    # DEPTH ONE: the namespace of every module has the access `ns->member`, one hop. The table is a compile-time fact
    # that every translation unit sees. Two hops mean that this file goes through the Vars of another module to get to a
    # third place. The operands that it reads in that way are not the operands that the reshape moved. An `_args` middle
    # is the operand record itself and is depth one by construction.
    for m in DEEP_NS_ACCESS.finditer(code):
        if m.group("mid").endswith("_args"):
            continue
        take(
            m.start(),
            "deep_ns_access",
            text=" ".join(m.group(0).split()),
            head=m.group("head"),
            mid=m.group("mid"),
        )

    # What the published table binds. Thus the step can see an entry with a declaration and no binding. There are two
    # forms. A designated initializer names its members. A positional initializer binds in declaration order, and names
    # nothing. mmgr writes all five of its tables in the second form.
    for m in HANDLE_TABLE.finditer(code):
        # Only a table whose type is a namespace, `<X>Ns`, is the handle table.
        if len(m.group("ns")) < 3 or not m.group("ns").endswith("Ns"):
            continue
        open_at = code.index("{", m.end() - 1)
        init = code[open_at + 1 : _close_brace(code, open_at) - 1]
        take(
            m.start(),
            "handle_table",
            ns=m.group("ns"),
            obj=m.group("obj"),
            bound=sorted(set(re.findall(r"\.(\w+)\s*=", init))),
            # The VALUES, in file order. Thus the step can match a prototype against the names in the table. A
            # designated initializer states the function for each member. A positional one states it by position, and
            # the reader with the Ns record resolves them.
            values=[v.strip() for v in _top_level_split(init) if v.strip()],
            binds=dict(re.findall(r"\.(\w+)\s*=\s*(?:&\s*)?([A-Za-z_]\w*)", init)),
            count=len([v for v in _top_level_split(init) if v.strip()]),
        )

    for start, ext_type, name in externs(code):
        take(start, "extern", type=ext_type.strip(), name=name)
    for m in OBJDEF.finditer(code):
        if any(a <= m.start() < b for a, b in spans):
            continue
        if m.group("type") in KEYWORD:
            continue
        take(
            m.start(),
            "object",
            name=m.group("name"),
            type=m.group("type"),
            static="static" in m.group("qual"),
            const="const" in m.group("qual"),
            array=bool(m.group("arr")),
        )

    els.sort(key=lambda p: p[0])
    out = [d for _, d in els]

    # Mark the module gate ONE time, while the step still has the text. Thus every later step reads the same answer.
    # `traits` does not find the gate on its own with a different rule. A second rule disagrees with module_gate, and
    # one disagreement then breaks three checks.
    gate = module_gate(raw)
    if gate:
        for d in out:
            if d["kind"] == "cond_open" and re.match(r"^\(?\s*%s\b" % re.escape(gate), d.get("expr", "")):
                d["is_gate"] = True
                break
    return out


# A declaration inside a function body that reserves storage by extent: `uint8_t buf[64];`. The golden reserves nothing
# in this way. Each region that it works in comes from the borrow, at a compile-time offset. Thus a local array is
# storage that the arena never sized, and the stack pays for it.
#
# The step does NOT exclude `const`. A const local with a literal extent is still an object with automatic storage. The
# compiler decides if it goes to .rodata or onto the stack on every call, and the source does not decide. Thus it counts
# as a mutable one does. The step records only its `const`. Thus the report can say the kind of each one.
LOCAL_ARRAY = re.compile(
    r"^[ \t]+(?!return\b|case\b|else\b)(?P<qual>(?:static\s+|const\s+|volatile\s+|register\s+)*)"
    r"(?P<type>[A-Za-z_]\w*(?:\s*\*)*)\s+(?P<name>[A-Za-z_]\w*)\s*\[(?P<extent>[^\];]*)\]\s*(?:=|;)",
    re.M,
)


def _local_arrays(body, raw):
    """Every function-local DATA array that reserves storage, as {name, type, extent, const, ...}.

    Data only. The step skips a `char` array and each object with a string literal initializer, for all qualifiers.
    Those are in flash. A move of one into the borrow does not save RAM, but SPENDS it. The code then copies the string
    into the arena, and does not use it at its place in flash. The check exists to find work buffers on the stack, and a
    string is not one.

    @p body is the blanked text, in which brackets and braces are syntax.

    @p raw is the same span with no blanks, in which the opening quote of an initializer is still visible.
    """
    out = []
    for m in LOCAL_ARRAY.finditer(body):
        typ = m.group("type").strip()
        if typ in KEYWORD or "char" in typ:
            continue
        after = raw[m.end() - 1 :].lstrip()
        if after.startswith("=") and after[1:].lstrip().startswith('"'):
            continue  # initialised from a string literal: flash, not a working buffer
        extent = " ".join(m.group("extent").split())
        out.append(
            {
                "name": m.group("name"),
                "type": typ,
                "extent": extent,
                "const": "const" in m.group("qual"),
                "static": "static" in m.group("qual"),
                # A literal extent is a fixed reservation that the borrow can carry. A named or computed extent can be a
                # VLA, which is a different defect with a different fix.
                "literal": bool(re.fullmatch(r"\d+[uUlL]*", extent)),
            }
        )
    return out


def _role(name):
    """The kind that the suffix of the name of a record states. A suffix, and not an identity. The golden tells Args, Ns
    and Ctx apart, and the own suffix of a target answers the same question about the target."""
    for suf in ("Args", "Ns", "Ctx", "Internal", "Handle"):
        if name.endswith(suf):
            return suf
    return "type"


FNPTR_OPEN = re.compile(r"\(\s*\*\s*")
FNPTR_REST = re.compile(r"(?:const\s+|volatile\s+)*(?P<name>[A-Za-z_]\w*)\s*\)\s*\((?P<params>.*)\)$")


def fnptr_member(line):
    """(ret, name, params) when line declares a function pointer `ret (*name)(params)`, or None."""
    for opener in FNPTR_OPEN.finditer(line):
        rest = FNPTR_REST.match(line, opener.end())
        if rest and "\n" not in line[: opener.start()]:
            return line[: opener.start()], rest.group("name"), rest.group("params")
    return None


def _members(body, form):
    """A record's members, as {name, fnptr, type}.

    The step reads a function-pointer member from inside its parentheses. A plain match of the last name on the line
    takes the last parameter of the signature as the entry name. Then all four entries of the golden have the name
    `work`, and every question about them compares one member against itself.
    """
    if form == "enum":
        return [x.strip().split("=")[0].strip() for x in body.split(",") if x.strip()]
    out = []
    for line in body.split(";"):
        line = " ".join(line.split())
        if not line:
            continue
        fp = fnptr_member(line)
        if fp:
            ret, name, params = fp
            out.append(
                {
                    "name": name,
                    "fnptr": True,
                    "type": "%s(*)(%s)" % (ret.strip(), " ".join(params.split())),
                    "params": _params(params),
                }
            )
            continue
        m = re.search(r"([A-Za-z_]\w*)\s*(\[[^\]]*\])?$", line)
        if m:
            out.append({"name": m.group(1), "fnptr": False, "type": line[: m.start(1)].strip()})
    return out


def _params(txt):
    txt = " ".join(txt.split())
    if txt in ("", "void"):
        return []
    out, depth, cur = [], 0, []
    for c in txt:
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _ret(head):
    head = " ".join(head.split())
    return re.sub(r"^(static|inline|const|PROTOCORE_\w+)\s+", "", head).strip()


# --- traits -----------------------------------------------------------------


def traits(design, which):
    """The design reduced to the questions a comparison can answer, all derived from the elements.

    A trait is a generic question, such as "which includes are above the enable gate". Thus the ANSWER of the golden is
    the reference, and nothing here states the answer.
    """
    kinds = [d["kind"] for d in design]
    t = {"file": which}
    t["order"] = _collapse(kinds)
    t["counts"] = {k: kinds.count(k) for k in sorted(set(kinds))}

    inc = [d for d in design if d["kind"] == "include"]
    t["includes"] = [d["path"] for d in inc]
    t["system_includes"] = [d["path"] for d in inc if d["system"]]

    # The gate the reader marked, not one found again by a second rule. See read_design.
    gate = next((i for i, d in enumerate(design) if d.get("is_gate")), None)
    t["gate_present"] = gate is not None
    above = design[:gate] if gate is not None else design
    below = design[gate:] if gate is not None else []
    t["includes_above_gate"] = [d["path"] for d in above if d["kind"] == "include"]
    t["includes_below_gate"] = [d["path"] for d in below if d["kind"] == "include"]
    t["constructs_above_gate"] = _collapse(
        [d["kind"] for d in above if d["kind"] not in ("license", "filedoc", "include", "guard_open", "define")]
    )

    recs = [d for d in design if d["kind"] == "record"]
    t["record_roles"] = sorted({d["role"] for d in recs})
    t["ns_records"] = [d["name"] for d in recs if d["role"] == "Ns"]
    t["args_records"] = sorted(d["name"] for d in recs if d["role"] == "Args")
    t["state_records"] = sorted(d["name"] for d in recs if d["role"] in ("Ctx", "Internal", "Handle"))
    t["public_records"] = sorted(d["name"] for d in recs if d["role"] == "type")

    ns = next((d for d in recs if d["role"] == "Ns"), None)
    t["ns_entry_types"] = sorted({m["type"] for m in ns["members"] if m["fnptr"]}) if ns else []
    t["ns_result_members"] = (
        [m["name"] for m in ns["members"] if not m["fnptr"] and not m["name"].endswith("_args")] if ns else []
    )
    t["ns_arg_members"] = [m["name"] for m in ns["members"] if m["name"].endswith("_args")] if ns else []

    t["externs"] = sorted((d["type"], d["name"]) for d in design if d["kind"] == "extern")
    t["extern_types"] = sorted({d["type"] for d in design if d["kind"] == "extern"})

    fns = [d for d in design if d["kind"] == "function"]
    t["nonstatic_functions"] = sorted(d["name"] for d in fns if not d["static"])
    t["public_param_shapes"] = sorted({tuple(d["params"]) for d in fns if not d["static"]})
    t["prototypes"] = sorted(d["name"] for d in design if d["kind"] == "prototype")
    t["prototype_param_shapes"] = sorted({tuple(d["params"]) for d in design if d["kind"] == "prototype"})
    # The same list without the borrow accessor, whose `(void)` is a second shape by definition and
    # says nothing about how operands reach an entry. Computed here and not in the check so both
    # the accessor exemption and its reason live in one place.
    _acc = {
        d["name"]
        for d in design
        if d["kind"] == "prototype"
        and d.get("ret", "").replace(" ", "") == "uint8_t*"
        and not [p for p in d.get("params", []) if p.strip() not in ("", "void")]
    }
    t["entry_param_shapes"] = sorted(
        {tuple(d["params"]) for d in design if d["kind"] == "prototype" and d["name"] not in _acc}
    )

    # An accessor for the OWN borrow of the module: `uint8_t *protocore_<x>_span(void)`. The step knows it by that
    # signature, and not by the name. Thus a function with `_span` in its name that takes operands is not one.
    # `protocore_span protocore_secure_span(size_t, size_t)` of mmgr is an arena allocator, and shares only the word
    # with this.
    #
    # It is NOT an entry, and cannot become one. An entry takes the borrow and returns void, and this returns the borrow
    # and takes nothing. It exists for a caller with no borrow of its own. That caller can then keep the guarantee that
    # a borrow is never null, as `HttpClient.post( protocore_http_client_span())` does.
    #
    # The golden has none, because the caller of sha256 supplies the borrow. A module that owns an arena region has one.
    # Such accessors must not count as flat declarations. If they do, `convert gen` tries to fold a function of the
    # wrong shape into the table.
    t["borrow_accessors"] = sorted(
        d["name"]
        for d in design
        if d["kind"] in ("prototype", "function")
        and not d.get("static")
        and d.get("ret", "").replace(" ", "") == "uint8_t*"
        and not [p for p in d.get("params", []) if p.strip() not in ("", "void")]
    )

    t["static_asserts_citing_borrow"] = sum(1 for d in design if d["kind"] == "static_assert" and d.get("cites_borrow"))
    offs = [d for d in design if d["kind"] == "define" and "_OFF_" in d.get("name", "")]
    t["offset_defines"] = sorted(d["name"] for d in offs)
    t["region_macros"] = sorted(d["name"] for d in design if d["kind"] == "define" and d.get("fn"))
    asserts = [d for d in design if d["kind"] == "static_assert"]
    t.update(_offset_chain(offs, asserts))
    t.update(_region_alignment([d for d in design if d["kind"] == "define" and d.get("fn")], asserts))
    # The OWN borrow pointer of the module is not stray state. A module that publishes `protocore_<x>_span()` holds its
    # bytes through one `static <X>OwnCtx s_own;`. That is the single pointer for each translation unit that the
    # doctrine of the golden allows, and the accessor uses that storage. If it counts, every such module answers no to a
    # check about state that it does not keep. The golden has none only because the caller of sha256 supplies the
    # borrow. For the same reason, it publishes no accessor.
    #
    # The step knows it by TYPE, and not by name: a `static SomethingElse s_own;` is ordinary file-scope state.
    own = {d["name"] for d in design if d["kind"] == "object" and d.get("type", "").endswith("OwnCtx")}
    t["borrow_holders"] = sorted(own)
    t["file_statics"] = sorted(
        d["name"]
        for d in design
        if d["kind"] == "object" and d.get("static") and not d.get("const") and d["name"] not in own
    )

    # Any test of the BORROW against null, in any position, and not only in an `if` condition. A form such as
    # `Euromap77.ok = work != NULL;` makes the whole success criterion of the entry a condition that is always true. An
    # `if`-shaped search does not see it.
    t["null_borrow_tests"] = sum(1 for d in design if d["kind"] == "null_borrow_test")

    # A call site that writes the borrow as null. The step keeps it as text, because the fix is per-site. The borrow
    # comes down from the entry that started the work, or from the own span of the callee. The choice depends on if the
    # callee reads what it gets.
    nulls = [d["text"] for d in design if d["kind"] == "null_borrow_arg"]
    t["null_borrow_args"] = len(nulls)
    t["null_borrow_calls"] = sorted(set(nulls))

    # An access to a namespace through the Vars of another module. The step counts them and keeps the chains, because
    # the fix is per-site. Each one becomes the direct `<X>V.member` that the flat table already offers. Only the hops
    # that land in another module's TABLE. A `->` through an operand that happens to be a pointer is an ordinary read,
    # and counting those reported nine modules for writing `TcpLowerV.pcb->ttl`.
    known = ns_pointer_members()
    deep = [
        d["text"]
        for d in design
        if d["kind"] == "deep_ns_access" and (d["mid"].endswith("V") or (d["head"], d["mid"]) in known)
    ]
    t["deep_ns_accesses"] = len(deep)
    t["deep_ns_chains"] = sorted(set(deep))

    # An entry with a member in the Ns struct and nothing in the brace of the table. `static const` fills each member
    # that an initializer omits with zeros. Thus the miss is a NULL function pointer. No optimization level and no
    # warning flag shows it until a caller calls it.
    table = next((d for d in design if d["kind"] == "handle_table"), None)
    t["unbound_entries"] = []
    # The FUNCTIONS that the table names, in each form. This separates a declaration that the shape requires from a flat
    # declaration. The golden declares four functions in its header, and defines four with external linkage in its .c.
    # Every one of them is a value in the table. A module with twelve entries declares twelve, and that is the same
    # design. The count is the size of the module, and not its shape.
    t["table_functions"] = []
    if table and ns:
        declared = [m["name"] for m in ns["members"] if m["fnptr"]]
        if table["binds"]:
            t["table_functions"] = sorted(set(table["binds"].values()))
        else:
            # POSITIONAL: the value at index i binds the i'th declared entry.
            t["table_functions"] = sorted(
                {re.sub(r"^&\s*", "", v) for v in table.get("values", []) if re.fullmatch(r"&?\s*[A-Za-z_]\w*", v)}
            )
        if table["bound"]:
            t["unbound_entries"] = sorted(e for e in declared if e not in table["bound"])
        else:
            # POSITIONAL: values bind in declaration order. Thus only the tail past the last value has no binding. The
            # mmgr module writes all its tables in this form, and every entry in them HAS a binding.
            t["unbound_entries"] = sorted(declared[table["count"] :])

    # Storage reserved on the stack instead of carved out of the borrow. Counted, and listed with
    # the function that reserves it, because the fix is per-array: each one becomes a region.
    la = [dict(a, fn=d["name"]) for d in design if d["kind"] == "function" for a in d.get("locals", [])]
    t["local_arrays"] = ["%s.%s[%s]" % (a["fn"], a["name"], a["extent"]) for a in la]
    t["local_arrays_literal"] = [x for x, a in zip(t["local_arrays"], la) if a["literal"]]
    t["local_arrays_const"] = [x for x, a in zip(t["local_arrays"], la) if a["const"]]
    t["ns_definition"] = sorted(d["name"] for d in design if d["kind"] == "object" and d["type"].endswith("Ns"))
    return t


def _offset_chain(offs, asserts):
    """Whether the borrow's regions are laid out as a chain, and whether the assert covers the end.

    The offsets of the golden are a running sum. The first is zero, and each one after it is the PREVIOUS offset plus
    the size of its region. Two regions that do not chain overlap. Both read the same bytes, and one writes over the
    other with no message. An assert that does not name the LAST offset sizes the borrow against a region that is not
    the far end. Thus the arena is short by exactly the last region, and nothing shows it until it corrupts a neighbor.

    Read by position, in file order. Thus the step reports an offset that chains onto an item other than its immediate
    predecessor. A name of another offset alone is not sufficient.
    """
    out = {
        "offset_first_is_zero": None,
        "offset_chain_links": None,
        "offset_chain_intact": None,
        "offset_assert_covers_last": None,
    }
    if not offs:
        return out
    names = [d["name"] for d in offs]
    first = offs[0].get("body", "").strip()
    out["offset_first_is_zero"] = bool(re.fullmatch(r"\(*\s*0[uU]?[lL]*\s*\)*", first))
    links = []
    for prev, cur in zip(offs, offs[1:]):
        body = cur.get("body", "")
        links.append(bool(re.search(WHOLE_WORD_PATTERN % re.escape(prev["name"]), body)))
    out["offset_chain_links"] = links
    out["offset_chain_intact"] = all(links) and out["offset_first_is_zero"]
    # The assert has to bound the LAST region. Thus it is the last offset's name it must carry.
    cite = [a for a in asserts if a.get("cites_borrow")]
    out["offset_assert_covers_last"] = any(
        re.search(WHOLE_WORD_PATTERN % re.escape(names[-1]), a.get("text", "")) for a in cite
    )
    return out


# A region macro that reaches its bytes through a cast: `((T *)(void *)((w) + X_OFF_Y))`. The cast adds an alignment
# requirement. A macro that gives a plain `(w) + OFF` stays uint8_t*, which has none.
CAST_REGION = re.compile(r"\(\s*(?P<type>[A-Za-z_]\w*)\s*\*\s*\)\s*\(\s*void\s*\*\s*\)")
# Types whose alignment is 1 by the standard. Thus an offset assert on them is a tautology. Every other type gets one,
# also a typedef that this reader cannot resolve. An assert that is not necessary costs a line. An absent assert costs a
# misaligned pointer with no diagnostic.
ALIGN_ONE = {"char", "uint8_t", "int8_t", "signed", "unsigned", "void", "byte"}
OFF_IN_BODY = re.compile(r"\b(\w*_OFF_\w+)\b")
# `OFF % _Alignof(T) == 0` with any spaces, and each form of alignof.
ALIGN_ASSERT = re.compile(r"\b(?P<off>\w+)\s*%\s*(?:_Alignof|alignof)\s*\([^)]+\)\s*==\s*0")


def is_offset_name(name):
    """True when name holds `_OFF_` with more of the name after it."""
    cut = name.find("_OFF_")
    return 0 <= cut < len(name) - len("_OFF_")


def _region_alignment(macros, asserts):
    """Which cast regions exist, and which of them an alignment assert actually covers.

    The size assert cannot stand in for this: it bounds the far end of the chain and says nothing
    about where any region begins. One odd-sized region inserted earlier leaves every later cast
    misaligned while the total still fits.

    The arena aligns the base up to PROTOCORE_ARENA_MAX_ALIGN. Thus the offset alone decides the alignment. An offset is
    a compile-time constant. Thus a static_assert checks it, and no runtime branch does.
    """
    regions = []
    for d in macros:
        body = d.get("body", "")
        m = CAST_REGION.search(body)
        if not m:
            continue  # yields uint8_t*: no alignment requirement to state
        if m.group("type") in ALIGN_ONE:
            continue  # alignment 1: the assert would read `OFF % 1 == 0`
        off = OFF_IN_BODY.search(body)
        regions.append({"macro": d["name"], "type": m.group("type"), "offset": off.group(1) if off else ""})
    covered = set()
    for a in asserts:
        for m in ALIGN_ASSERT.finditer(a.get("text", "")):
            if is_offset_name(m.group("off")):
                covered.add(m.group("off"))
    return {
        "cast_regions": ["%s->%s@%s" % (r["macro"], r["type"], r["offset"]) for r in regions],
        "cast_regions_unaligned": [
            "%s->%s@%s" % (r["macro"], r["type"], r["offset"]) for r in regions if r["offset"] not in covered
        ],
    }


def _collapse(seq):
    """A run of the same kind is one entry: three includes in a row is 'includes', not an order."""
    out = []
    for k in seq:
        if not out or out[-1] != k:
            out.append(k)
    return out


# --- comparison -------------------------------------------------------------

# The step compares a trait whose VALUE is the own vocabulary of the module by count, and not by name. The args records
# of every module have the name of that module. A list of them reports every module as divergent from every other. The
# step compares the structural traits exactly.
SHAPE_ONLY = (
    "null_borrow_calls",
    "deep_ns_chains",
    "args_records",
    "ns_records",
    "state_records",
    "public_records",
    "externs",
    "extern_types",
    "nonstatic_functions",
    "prototypes",
    "offset_defines",
    "region_macros",
    "file_statics",
    "ns_definition",
    "ns_result_members",
    "ns_arg_members",
    "includes",
    "includes_below_gate",
    "system_includes",
)


def _plain(v):
    """A value through the own vocabulary of JSON. Thus the step compares both sides in one form.

    The substitution of the traits of the golden serializes them again, and that turns every tuple into a list. A
    compare of that against a tuple of a target reports a divergence between two values that are the same. The golden
    then diverges from itself, on every module.
    """
    return json.loads(json.dumps(v, default=str))


def compare(gold, tgt):
    """Every trait where the target's answer differs from the golden's, as (trait, gold, target)."""
    out = []
    for k in sorted(set(gold) | set(tgt)):
        if k == "file":
            continue
        g, v = _plain(gold.get(k)), _plain(tgt.get(k))
        if k in SHAPE_ONLY:
            g, v = len(g or []), len(v or [])
        if g == v:
            continue
        out.append((k, _short(g), _short(v)))
    return out


def _short(v, cap=64):
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= cap else s[: cap - 1] + "..."


def design_of(hrel):
    """The (identity, header traits, source traits) of one module."""
    hp = os.path.join(R, hrel.replace("/", os.sep))
    cp = hp[:-2] + ".c"
    htext = io.open(hp, encoding="utf-8").read()
    ctext = io.open(cp, encoding="utf-8").read() if os.path.exists(cp) else ""
    ident = identity(htext, ctext, hp)
    h = traits(read_design(hp), "header")
    c = traits(read_design(cp), "source") if ctext else None
    _cross(h, c)
    return ident, h, c


def _cross(h, c):
    """The traits that need BOTH files: what the header declares against what its table binds.

    The table is in the header, and the functions are in the .c. Thus neither file alone can say if the shape asks for a
    declaration. Together they can, and the answer is a NAME. It is not a count. `protocore_sha256_update` has a
    declaration, a definition and a binding. A `protocore_foo_reset` that no table names is flat, for any count of
    entries beside it.

    A module with no table gets no answer here, and not a wrong answer. Every name looks unbound, and that reports the
    absence of a table two times. The `namespace` check sees it.
    """
    named = set(h.get("table_functions") or [])
    for t in (h, c):
        if t is None:
            continue
        ok = named | set(t.get("borrow_accessors") or [])
        t["unbound_prototypes"] = sorted(p for p in t.get("prototypes", []) if p not in ok) if named else []
        t["unbound_functions"] = sorted(f for f in t.get("nonstatic_functions", []) if f not in ok) if named else []


def golden_designs():
    return design_of(GOLDEN)


def diverge(hrel, gid=None, gh=None, gc=None):
    """Every divergence of one module from the golden, header and source, after substitution."""
    if gh is None:
        gid, gh, gc = golden_designs()
    ident, h, c = design_of(hrel)
    subs = lambda x: json.loads(substitute(json.dumps(x), gid, ident))
    out = [("header", k, g, v) for k, g, v in compare(subs(gh), h)]
    if c is None:
        out.append(("source", "exists", "yes", "no"))
    else:
        out += [("source", k, g, v) for k, g, v in compare(subs(gc), c)]
    return ident, out


def modules(roots):
    """Every .h under the roots, repo-relative and sorted."""
    out = []
    for root in roots:
        for dirpath, _, names in os.walk(os.path.join(R, root.replace("/", os.sep))):
            for n in names:
                if n.endswith(".h"):
                    out.append(os.path.relpath(os.path.join(dirpath, n), R).replace("\\", "/"))
    return sorted(out)


def read_tree(roots):
    """Every module under the roots, read once: (rel, divergences, error, identity, header, source)."""
    gid, gh, gc = golden_designs()
    seen, values = [], {}
    for rel in modules(roots):
        if rel == GOLDEN:
            continue
        try:
            ident, h, c = design_of(rel)
            subs = lambda x: json.loads(substitute(json.dumps(x), gid, ident))
            ds = [("header", k, g, v) for k, g, v in compare(subs(gh), h)]
            ds += (
                [("source", "exists", "yes", "no")]
                if c is None
                else [("source", k, g, v) for k, g, v in compare(subs(gc), c)]
            )
        except Exception as ex:
            seen.append((rel, None, "%s: %s" % (type(ex).__name__, ex), None, None, None))
            continue
        seen.append((rel, ds, None, ident, h, c))
        for w, k, _, v in ds:
            values.setdefault("%s.%s" % (w, k), set()).add(v)
    return seen, values


# THE CHECKS. One question each, with a yes or no for any module. The own answer of the GOLDEN is what "yes" means.
# Every predicate below takes the traits of the golden (gh, gc) beside those of the target. Thus no predicate states a
# value. A check that the golden itself fails is a bug in the check, which `shapeaudit.py selfcheck` is there to catch.
#
# The verb column is the tool the surface already documents for that shape (`harness.py help
# convert`). A check says which question a module answers no to; the verb says which tool answers it.
CHECKS = [
    (
        "namespace",
        "is there one <X>Ns, externed, and defined in the .c?",
        lambda h, c, gh, gc: len(h["ns_records"]) == len(gh["ns_records"])
        and len(h["externs"]) == len(gh["externs"])
        and len(c["ns_definition"]) == len(gc["ns_definition"]),
        CONVERT_GEN,
    ),
    (
        # NOT a count against the four of the golden. The golden DECLARES four functions, and the table binds them by
        # name. Thus they need external linkage, and a declaration to bind against. A compare of four with the twelve of
        # another module marks a module with more entries as divergent, and that is wrong. A flat declaration is one
        # that NO table names.
        "no flat decls",
        "is every function the header declares one the table binds?",
        lambda h, c, gh, gc: len(h["unbound_prototypes"]) == len(gh["unbound_prototypes"]),
        CONVERT_GEN,
    ),
    (
        # "Has at least one Args record" is not the same question. A module whose entries take no operands has nothing
        # to put in one, and answers this with no content. The single entry of http_clock reads the clock of the build
        # and takes nothing. The header of tls13_rpk says the same of a module that holds nothing between calls.
        #
        # The check exists to find an operand that arrives as a PARAMETER. The only item in the parameter list of an
        # entry is the borrow. `entries take borrow` reads that from the Ns struct, and this check reads it from the
        # declarations. Thus the check finds a flat function that no table binds, also before the table exists.
        "operands are members",
        "is every operand an args member rather than a parameter?",
        lambda h, c, gh, gc: h["entry_param_shapes"] == gh["entry_param_shapes"]
        or (not h["entry_param_shapes"] and not h["args_records"]),
        CONVERT_GEN,
    ),
    (
        "entries take borrow",
        "does every entry take exactly the borrow and nothing else?",
        lambda h, c, gh, gc: h["ns_entry_types"] == gh["ns_entry_types"],
        CONVERT_GEN,
    ),
    (
        "depth one",
        "is every namespace reached in one hop rather than through another module's Vars?",
        lambda h, c, gh, gc: h["deep_ns_accesses"] == gh["deep_ns_accesses"]
        and c["deep_ns_accesses"] == gc["deep_ns_accesses"],
        "convert handle",
    ),
    (
        "table bound",
        "does the table bind every entry the Ns struct declares?",
        lambda h, c, gh, gc: h["unbound_entries"] == gh["unbound_entries"],
        "convert handle",
    ),
    (
        "ctx private",
        "is the state record kept out of the header?",
        lambda h, c, gh, gc: len(h["state_records"]) == len(gh["state_records"]),
        "convert pimpl",
    ),
    (
        "no internal handle",
        "is state reached through the borrow rather than a struct <X>Internal *?",
        lambda h, c, gh, gc: not any(
            n.endswith(("Internal", "Handle")) for n in h["state_records"] + c["state_records"]
        ),
        "convert pimpl",
    ),
    (
        "no file statics",
        "is the .c free of file-scope mutable state?",
        lambda h, c, gh, gc: len(c["file_statics"]) == len(gc["file_statics"]),
        CONVERT_FUNNEL,
    ),
    (
        "borrow carved",
        "does the .c carve the borrow at compile-time offsets under one static_assert?",
        lambda h, c, gh, gc: bool(c["offset_defines"]) == bool(gc["offset_defines"])
        and c["static_asserts_citing_borrow"] == gc["static_asserts_citing_borrow"]
        and bool(c["region_macros"]) == bool(gc["region_macros"]),
        CONVERT_FUNNEL,
    ),
    (
        "no local arrays",
        "is every working buffer a borrow region rather than a local array?",
        # A local array is storage that the arena never sized, and the fix is the same for all of them. It becomes a
        # region at an offset in the borrow. A const local counts too. The compiler decides if such a local with a
        # literal extent goes to .rodata or onto the stack on each call. The source does not decide.
        lambda h, c, gh, gc: len(c["local_arrays"]) == len(gc["local_arrays"]),
        CONVERT_FUNNEL,
    ),
    (
        "offsets chain",
        "does each region offset build on the one before it, starting at zero?",
        lambda h, c, gh, gc: c["offset_chain_intact"] == gc["offset_chain_intact"],
        CONVERT_FUNNEL,
    ),
    (
        "assert covers last",
        "does the static_assert size the borrow against the LAST region?",
        lambda h, c, gh, gc: c["offset_assert_covers_last"] == gc["offset_assert_covers_last"],
        CONVERT_FUNNEL,
    ),
    (
        "offsets aligned",
        "does every region reached through a cast assert its offset is aligned for that type?",
        # The size assert bounds the far end and says nothing about where a region begins. Thus this is a separate
        # question. The golden answers zero cast regions with no assert, and it earns that answer with no exemption. The
        # file sha256.c asserts SHA256_OFF_CTX against alignof(Sha256Ctx), and SHA256_OFF_STATE against
        # alignof(uint32_t).
        lambda h, c, gh, gc: len(c["cast_regions_unaligned"]) == len(gc["cast_regions_unaligned"]),
        CONVERT_FUNNEL,
    ),
    (
        "no null-borrow test",
        "is the .c free of branches testing the borrow for null?",
        # A borrow comes from the arena. Thus the branch is dead on every call. The answer of the golden is zero, and
        # sha256.c has no such branch. A test that asserts the refusal of a null borrow is stale. Delete the test, and
        # never restore the branch.
        lambda h, c, gh, gc: c["null_borrow_tests"] == gc["null_borrow_tests"],
        "convert unnull",
    ),
    (
        "no null borrow passed",
        "is the file free of calls handing null where a borrow goes?",
        lambda h, c, gh, gc: h["null_borrow_args"] == gh["null_borrow_args"]
        and c["null_borrow_args"] == gc["null_borrow_args"],
        "convert unnull",
    ),
    (
        "guarded",
        "is the file wrapped in its include guard and its enable gate?",
        lambda h, c, gh, gc: h["gate_present"] == gh["gate_present"] and c["gate_present"] == gc["gate_present"],
        CONVERT_SHAPE,
    ),
    (
        # The gate exists so that a disabled module costs nothing. An include above it comes in, if the build has the
        # module or not. Thus the rule is about what is ABOVE: only the config. The text below it is the dependency list
        # of the module, and the module decides its length. The header of the golden needs no other header, and that of
        # fe25519 needs ct_eq.h. That is the same placement, and not a divergence.
        #
        # The step compares the paths, and does not count them. The one include of the golden above the gate is
        # protocore_config.h, by name. If not, a module with a different header above the gate answers yes, because it
        # has exactly one. The check asks only a file that HAS a gate. With no gate, `includes_above_gate` is the whole
        # file, and every module answers no to a question with no subject. That is the finding of `guarded`, which
        # reports it there one time, and this check does not report it again.
        "includes placed",
        "does only the config include sit above the gate, and everything else below?",
        lambda h, c, gh, gc: (not h["gate_present"] or h["includes_above_gate"] == gh["includes_above_gate"])
        and (not c["gate_present"] or c["includes_above_gate"] == gc["includes_above_gate"]),
        CONVERT_SHAPE,
    ),
    (
        # Same correction as `no flat decls`, from the other side. The .c of the golden defines four functions with
        # external linkage, and they are the four that the table binds. All else that it defines is static. Thus the
        # question is if a non-static function has no binding, and not how many are non-static. The check also asks that
        # the header defines none, and that nothing is above the gate.
        "functions placed",
        "is every function the .c defines either static or bound by the table, and nothing above the gate?",
        lambda h, c, gh, gc: len(c["unbound_functions"]) == len(gc["unbound_functions"])
        and len(h["nonstatic_functions"]) == len(gh["nonstatic_functions"])
        and c["constructs_above_gate"] == gc["constructs_above_gate"],
        CONVERT_SHAPE,
    ),
    (
        "decls wrapped",
        "are the declarations inside EMBED_BEGIN_DECLS / END_DECLS?",
        lambda h, c, gh, gc: h["counts"].get("decls_open", 0) == gh["counts"].get("decls_open", 0)
        and c["counts"].get("decls_open", 0) == gc["counts"].get("decls_open", 0),
        CONVERT_SHAPE,
    ),
]


# A check that cannot apply is not a check that failed. The step reads the preconditions from the module,
# and does not list them for each module.
#
# No .c: a header with no implementation beside it answers nothing about an implementation.
#
# No borrow: a module that names no PROTOCORE_<X>_BORROW carves none. Thus the three questions about
# the carve of the borrow have no subject. Such a module does NOT pass. The report gives n/a, and counts it
# separately. A module that SHOULD own state, and does not name a borrow, is the case for `convert gen`.
# The namespace and operand checks above already catch it.
BORROW_CHECKS = ("borrow carved", "offsets chain", "assert covers last", "no local arrays")

# No gate: with no gate, `includes_above_gate` is the whole file. Thus a module with no gate answers no
# to a question with no subject. The finding of that module is the MISSING GATE, which `guarded`
# reports. A second report makes one defect look like two. A module with a gate in one file and not in
# the other still answers for the file that has one. The predicate skips only the half with no gate.
GATE_CHECKS = ("includes placed",)

# No flag: `guarded` asks if the enable gate of the file wraps it. A module for which the config declares
# no PROTOCORE_ENABLE_* has no gate, and never gets one. The arena, span, physical, the mount registry
# and many other modules are the substrate that every build links. They have no gate by design. If they
# count, `guarded` is a number that cannot get to zero, and nobody acts on such a number. The few
# modules that DO have a flag and ignore it then hide among the many that cannot have one.
#
# This is the same n/a as BORROW_CHECKS, for the same reason: a question with no subject is not a
# question that the module failed. See own_flag_of() for the reason that the match is loose by design.
#
# The exemption needs BOTH halves: no flag of its own name, AND no gate in fact. A module often gates on
# a flag with a different name. mnt_ram is behind PROTOCORE_ENABLE_MNT, and tls_record behind
# PROTOCORE_ENABLE_TLS. An exemption for those gives an n/a to modules that answer the question with a
# yes. Only a module with no flag and no gate gets a question about a gate that does not exist.
FLAG_CHECKS = ("guarded",)


def answers(h, c, gh, gc, ident=None):
    """Every check's answer for one module, in order: True yes, False no, None not applicable."""
    out = []
    for name, q, test, verb in CHECKS:
        if (
            c is None
            or (name in BORROW_CHECKS and ident is not None and not ident.get("borrow"))
            or (
                name in FLAG_CHECKS
                and ident is not None
                and not ident.get("own_flag")
                and not h.get("gate_present")
                and not c.get("gate_present")
            )
            or (name in GATE_CHECKS and not h.get("gate_present") and not c.get("gate_present"))
        ):
            out.append((name, None, verb))
            continue
        try:
            out.append((name, bool(test(h, c, gh, gc)), verb))
        except (TypeError, KeyError, IndexError):
            out.append((name, None, verb))
    return out


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:]
    if not argv:
        argv = ["families"]  # the census is what a bare run is for
    cmd, rest = argv[0], argv[1:]

    if cmd == "design":
        for rel in rest:
            ident, h, c = design_of(rel)
            print(json.dumps({"identity": ident, "header": h, "source": c}, indent=2, default=str))
        return 0

    if cmd == "diff":
        gid, gh, gc = golden_designs()
        for rel in rest:
            ident, ds = diverge(rel, gid, gh, gc)
            print("%s  [%s]" % (rel, ident["module"]))
            if not ds:
                print("   golden")
            for where, k, g, v in ds:
                print("   %-7s %-28s golden=%-30s this=%s" % (where, k, g, v))
        return 0

    if cmd == "selfcheck":
        # A check the golden fails is a bug in the check. It would mark all 400 modules
        # divergent on a question the target of the conversion does not itself answer yes to.
        gid, gh, gc = golden_designs()
        bad = [(n, q) for (n, ans, _), (_, q, _, _) in zip(answers(gh, gc, gh, gc), CHECKS) if ans is not True]
        for name, q, _, _ in CHECKS:
            ans = {n: a for n, a, _ in answers(gh, gc, gh, gc)}[name]
            print("   %-3s %-22s %s" % ("yes" if ans else "NO", name, q))
        print("\n%s: %d checks, %d the golden itself fails" % (GOLDEN, len(CHECKS), len(bad)))
        return 1 if bad else 0

    if cmd == "check":
        gid, gh, gc = golden_designs()
        for rel in rest:
            ident, h, c = design_of(rel)
            print("%s  [%s]" % (rel, ident["module"]))
            for name, ans, verb in answers(h, c, gh, gc):
                mark = "yes" if ans else ("---" if ans is None else "NO ")
                print("   %-3s %-22s %s" % (mark, name, "" if ans else "-> " + verb))
        return 0

    if cmd in ("families", "route"):
        roots = [a for a in rest if not a.startswith("-")] or ["src"]
        quiet = "--quiet" in rest
        gid, gh, gc = golden_designs()
        seen, _ = read_tree(roots)

        # A family is the ANSWER VECTOR: the questions that this module says no to. Two modules in one family fail the
        # same set of checks. Thus one dry run stands for both, and the sample is then a true sample, and not a guess.
        fam, verbs = {}, {}
        na = {}
        for rel, ds, err, ident, h, c in seen:
            if err:
                fam.setdefault(("UNREADABLE",), []).append(rel)
                continue
            a = answers(h, c, gh, gc, ident)
            # n/a is NOT yes. A signature from the no-set alone puts a header with no .c in the same family as a module
            # that answers yes to every question. A header with no .c answers nothing about an implementation. The
            # census then reports it as already golden.
            sig = tuple(n for n, ok, _ in a if ok is False)
            sig += tuple("%s (n/a)" % n for n, ok, _ in a if ok is None)
            fam.setdefault(sig, []).append(rel)
            for n, ok, v in a:
                if ok is False:
                    verbs.setdefault(n, v)
                elif ok is None:
                    na[n] = na.get(n, 0) + 1

        for sig, rels in sorted(fam.items(), key=lambda p: (-len(p[1]), p[0])):
            print("=" * 96)
            no = [n for n in sig if not n.endswith("(n/a)")]
            print(
                "%3d modules   %d no, %d n/a" % (len(rels), len(no), len(sig) - len(no))
                if sig
                else "%3d modules   answers YES to every check" % len(rels)
            )
            for n in no:
                print("      NO  %-22s -> %s" % (n, verbs.get(n, "")))
            for n in sig:
                if n.endswith("(n/a)"):
                    print("      n/a %s" % n[: -len(" (n/a)")])
            for rel in rels if not quiet else rels[:3]:
                print("         " + rel)
            if quiet and len(rels) > 3:
                print("         ... and %d more" % (len(rels) - 3))

        print("=" * 96)
        print("%d modules in %d families\n" % (len(seen), len(fam)))
        tally = {}
        for sig, rels in fam.items():
            for n in sig:
                tally[n] = tally.get(n, 0) + len(rels)
        print("%-24s %-16s %8s %8s" % ("check", "verb", "no", "n/a"))
        for name, q, _, verb in CHECKS:
            print("%-24s %-16s %8d %8d" % (name, verb, tally.get(name, 0), na.get(name, 0)))
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
