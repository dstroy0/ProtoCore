"""Self-test for shapeaudit.py: the reader names constructs, and the checks answer about them.

The main one is `selfcheck`. Every check reads the own answer of the golden as its reference. A
check that the golden fails marks all 400 modules divergent. The question is then one that the
target of the conversion does not satisfy itself. It fails with no error, as a bigger number.
"""

import io, os, re, sys

sys.path.insert(0, __file__.rsplit("shapeaudit_test.py", 1)[0])
import shapeaudit as S  # noqa: E402

FUNCTIONS_PLACED = "functions placed"
INCLUDES_PLACED = "includes placed"
NO_FLAT_DECLS = "no flat decls"
PROTOCORE_CONFIG_H = "protocore_config.h"
SHAPEAUDIT_PY = "shapeaudit.py"

FAIL = 0


def check(name, cond):
    global FAIL
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        FAIL += 1


def design(text, suffix=".c"):
    """Parse a snippet by writing it where the reader can read it."""
    p = os.path.join(S.R, "build", "shapeaudit_test", "probe" + suffix)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        return S.read_design(p)
    finally:
        os.remove(p)


def one(design_, kind):
    return [d for d in design_ if d["kind"] == kind]


print("the golden answers yes to every check")
gid, gh, gc = S.golden_designs()
for name, ans in S.answers(gh, gc, gh, gc, gid):
    check(name, ans is True)
print()

print("identity is read off the pair, not guessed")
check("module", gid["module"] == "zigbee")
check("object", gid["object"] == "Zigbee")
check("namespace type", gid["ns"] == "ZigbeeNs")
check("gate", gid["gate"] == "PROTOCORE_ENABLE_ZIGBEE")
check("borrow", gid["borrow"] == "PROTOCORE_ZIGBEE_BORROW")
print()

print("substitution rewrites the longest token first")
out = S.substitute(
    "PROTOCORE_ZIGBEE_BORROW ZigbeeNs Zigbee zigbee",
    gid,
    {"module": "dnp3", "object": "Dnp3", "ns": "Dnp3Ns", "gate": "G", "guard": "H", "borrow": "PROTOCORE_DNP3_BORROW"},
)
check("the borrow is not left as a tail of itself", out == "PROTOCORE_DNP3_BORROW Dnp3Ns Dnp3 dnp3")
print()

print("a function-pointer member is named from inside its parentheses")
d = design("typedef struct\n{\n    void (*const init)(embed_u8 *restrict work);\n    proto_bool ok;\n} FooNs;\n", ".h")
mem = one(d, "record")[0]["members"]
check("the entry is called init, not work", mem[0]["name"] == "init")
check("it is seen as a function pointer", mem[0]["fnptr"] is True)
check("the result member is not one", mem[1] == {"name": "ok", "fnptr": False, "type": "proto_bool"})
print()

print("static_assert is not a prototype")
d = design('static_assert(A + sizeof(embed_u32) * 8 <= PROTOCORE_FOO_BORROW, "short");\n')
check("read as an assert", len(one(d, "static_assert")) == 1)
check("and not as a function", one(d, "prototype") == [])
check("it is seen to cite the borrow", one(d, "static_assert")[0]["cites_borrow"] is True)
print()

print("local arrays: data only; thus a flash string does not go into RAM")
d = design(
    "static void f(void)\n{\n"
    "    embed_u8 buf[64];\n"
    '    const char name[] = "protocore";\n'
    '    const char *const tab[3] = {"a", "b", "c"};\n'
    "    const embed_u8 k[16] = {0};\n"
    "    embed_u8 vla[n];\n"
    "}\n"
)
got = [a["name"] for a in one(d, "function")[0]["locals"]]
check("a working buffer is found", "buf" in got)
check("a const data array is found too", "k" in got)
check("a char array initialised from a string is not", "name" not in got)
check("nor is a table of pointers to literals", "tab" not in got)
check("a non-literal extent is still storage", "vla" in got)
check(
    "and it is marked as not literal",
    [a for a in one(d, "function")[0]["locals"] if a["name"] == "vla"][0]["literal"] is False,
)
print()

print("the offset chain is read positionally")
d = design(
    "#define F_OFF_A 0u\n"
    "#define F_OFF_B (F_OFF_A + sizeof(FCtx))\n"
    "#define F_OFF_C (F_OFF_B + 64u)\n"
    'static_assert(F_OFF_C + 32u <= PROTOCORE_F_BORROW, "short");\n'
)
t = S.traits(d, "source")
check("first offset is zero", t["offset_first_is_zero"] is True)
check("every link holds", t["offset_chain_links"] == [True, True])
check("so the chain is intact", t["offset_chain_intact"] is True)
check("and the assert covers the last region", t["offset_assert_covers_last"] is True)

d = design(
    "#define F_OFF_A 0u\n"
    "#define F_OFF_B (F_OFF_A + sizeof(FCtx))\n"
    "#define F_OFF_C (F_OFF_A + 64u)\n"
    'static_assert(F_OFF_B + 32u <= PROTOCORE_F_BORROW, "short");\n'
)
t = S.traits(d, "source")
check("an offset chained past its predecessor breaks the chain", t["offset_chain_links"] == [True, False])
check("which is reported, not accepted for naming an offset", t["offset_chain_intact"] is False)
check("an assert against a middle region does not cover the last", t["offset_assert_covers_last"] is False)
print()

print("a cast region needs its offset asserted; a embed_u8* region does not")
d = design(
    "#define F_OFF_A 0u\n"
    "#define F_OFF_B (F_OFF_A + sizeof(FCtx))\n"
    'static_assert(F_OFF_A % _Alignof(FCtx) == 0, "misaligned");\n'
    "#define F_CTX(w) ((FCtx *)(void *)((w) + F_OFF_A))\n"
    "#define F_BUF(w) ((w) + F_OFF_B)\n"
    "#define F_ACC(w) ((embed_u32 *)(void *)((w) + F_OFF_B))\n"
)
t = S.traits(d, "source")
check("the two casts are found", len(t["cast_regions"]) == 2)
check("the plain embed_u8* region is not a cast region", "F_BUF" not in " ".join(t["cast_regions"]))
check("the asserted one is covered", "F_CTX" not in " ".join(t["cast_regions_unaligned"]))
check("the unasserted one is reported", "F_ACC" in " ".join(t["cast_regions_unaligned"]))

d = design(
    "#define F_OFF_A 0u\n"
    'static_assert(F_OFF_A + 4u <= PROTOCORE_F_BORROW, "short");\n'
    "#define F_CTX(w) ((FCtx *)(void *)((w) + F_OFF_A))\n"
)
t = S.traits(d, "source")
check("a SIZE assert does not count as an alignment one", t["cast_regions_unaligned"] == ["F_CTX->FCtx@F_OFF_A"])
print()

print("the null test of the borrow is found in each form")
d = design(
    "static void f(embed_u8 *restrict work)\n{\n"
    "    if (!work || !Ns.args.out)\n    {\n        return;\n    }\n"
    "}\n"
    "static void g(embed_u8 *restrict work)\n{\n"
    "    Ns.ok = work != NULL;\n"
    "}\n"
    "static void h(EmCtx *e)\n{\n"
    "    if (e->work == NULL)\n    {\n        return;\n    }\n"
    "}\n"
)
t = S.traits(d, "source")
found = " | ".join(x["text"] for x in d if x["kind"] == "null_borrow_test")
check("the `if (!work || ...)` disjunct is found", "!work" in found)
# The test covers the assignment form, because a search for the if form walks past it.
check("the `ok = work != NULL` assignment is found too", "work != NULL" in found)
check("a struct member called work is NOT counted", "e->work" not in found)
check("so the count is two, not three", t["null_borrow_tests"] == 2)
print()

print("a call does not write the borrow as null")
d = design(
    "static void f(embed_u8 *restrict work)\n{\n"
    "    Der.read(work);\n"
    "    Der.enter(NULL);\n"
    "    Hpack.encode_header(nullptr);\n"
    "    memset(p, 0, n);\n"
    '    log_it("Der.read(NULL) used to be written here");\n'
    "}\n"
)
t = S.traits(d, "source")
# The other half of `no null-borrow test`: that one asks whether the CALLEE doubts the guarantee,
# this one asks whether the CALLER keeps it. Sixty-two of the sixty-three in the tree reached
# entries that discard the argument. Thus nothing crashed and nothing reported them.
check("a null borrow argument is found", t["null_borrow_args"] == 2)
check("both spellings count", t["null_borrow_calls"] == ["Der.enter(NULL)", "Hpack.encode_header(nullptr)"])
check("a real borrow is not one", "Der.read(work)" not in " ".join(t["null_borrow_calls"]))
# `memset(p, 0, n)` is a call with a literal 0 and no borrow anywhere near it.
check("an unrelated zero argument is not one", "memset" not in " ".join(t["null_borrow_calls"]))
check("and the same call inside a string is not code", t["null_borrow_args"] == 2)
print()

print("a namespace is reached in one hop, and the reader can tell which hop it is")
gsrc = io.open(
    S.__file__.rsplit(SHAPEAUDIT_PY, 1)[0] + "../../src/services/radio/zigbee/zigbee.c", encoding="utf-8"
).read()


# The probe goes on the line after the gate of the golden source. The .c has no BEGIN_DECLS.
GOLDEN_GATE = "#if PROTOCORE_ENABLE_ZIGBEE\n"


def deep(inject):
    return S.traits(design(gsrc.replace(GOLDEN_GATE, GOLDEN_GATE + inject + "\n", 1)), "source")


check("the golden reaches nothing at depth two", deep("")["deep_ns_accesses"] == 0)
# `<X>V.<entry>_args.<operand>` IS the single hop. If this counts, every converted module answers
# no to the question, and the result of the check has no value.
check(
    "an operand read is not a detour",
    deep("static void probe(void) { ZigbeeV.update_args.len = 1; }")["deep_ns_accesses"] == 0,
)
# A REAL pair: session.h declares `WorkerNs *workers;` in SessionVars. The pair must be real. The
# check reads from that declaration if the hop goes into the table of another module. It does not
# read it from the shape of the expression. That is the purpose of the check.
check("the index knows a namespace pointer when it sees one", ("SessionV", "workers") in S.ns_pointer_members())
t = deep("static void probe(void) { SessionV.workers->pump = 1; }")
check("reaching another namespace through one is a reach", t["deep_ns_accesses"] == 1)
check("and the chain is kept, because the fix is per-site", t["deep_ns_chains"] == ["SessionV.workers->pump"])
# Same expression shape, ordinary pointer operand. lower.h declares `protocore_pcb *pcb;`, and
# counting this reported nine modules for reading a field of something they point at.
check(
    "a hop through a plain pointer operand is not",
    deep("static void probe(void) { TcpLowerV.pcb->ttl = 1; }")["deep_ns_accesses"] == 0,
)
check(
    "so is a nested Vars",
    deep("static void probe(void) { ZigbeeV.OtherV.slot = 1; }")["deep_ns_accesses"] == 1,
)
# Every regex over this tree goes through the code mask or it reads the prose above the code.
check(
    "the same chain in a comment is prose",
    deep("// was ZigbeeV.workers->pump = 1;")["deep_ns_accesses"] == 0,
)
print()

print("an entry declared in the Ns struct is bound by the table")
ghsrc = io.open(
    S.__file__.rsplit(SHAPEAUDIT_PY, 1)[0] + "../../src/services/radio/zigbee/zigbee.h", encoding="utf-8"
).read()
check("the golden leaves none unbound", S.traits(design(ghsrc, ".h"), "header")["unbound_entries"] == [])
victim = re.search(r"\(\*(?:const )?(\w+)\)", ghsrc).group(1)
# The first binding shares its line with the open brace of the table. Thus the pattern does not anchor on a newline.
dropped = re.sub(r"\.%s\s*=\s*\w+,\s*" % victim, "", ghsrc, count=1)
check("dropping one binding is not silent", dropped != ghsrc)
# `static const` zero-fills what the initializer omits: the miss is a NULL function pointer that
# compiles, links, and segfaults on the first call. forwarded_trust shipped one.
check(
    "an unbound entry is named, not zero-filled quietly",
    S.traits(design(dropped, ".h"), "header")["unbound_entries"] == [victim],
)
# POSITIONAL. mmgr writes all five of its tables as `{fn, fn, fn}`, with no `.name =`. A read of
# only designated initializers says that every entry in them has no binding. That is wrong,
# because they are bound in order. The positional form is the other legal form.
POSITIONAL = """#ifndef P_H
#define P_H
#if PROTOCORE_ENABLE_P
PROTOCORE_BEGIN_DECLS
typedef struct { void (*const a)(embed_u8 *restrict work); void (*const b)(embed_u8 *restrict work); } PNs;
void p_a(embed_u8 *restrict work);
void p_b(embed_u8 *restrict work);
static const PNs p __attribute__((unused)) = {p_a, p_b};
PROTOCORE_END_DECLS
#endif
#endif
"""
check("a positional table binds in order", S.traits(design(POSITIONAL, ".h"), "header")["unbound_entries"] == [])
check(
    "and a short positional table leaves the tail unbound",
    S.traits(design(POSITIONAL.replace("{p_a, p_b}", "{p_a}"), ".h"), "header")["unbound_entries"] == ["b"],
)
print()

print("a check that cannot apply is n/a, never no")
na = {n: a for n, a in S.answers(gh, None, gh, gc, gid)}
check("a header with no .c answers nothing", all(v is None for v in na.values()))
na = {n: a for n, a in S.answers(gh, gc, gh, gc, dict(gid, borrow=""))}
check("no borrow means the borrow questions have no subject", na["borrow carved"] is None)
check("and the offsets question with it", na["offsets chain"] is None)
check("but the namespace question still applies", na["namespace"] is True)
print()

print("the gate is the conditional that wraps the body, not the first one in the file")
# The first `#if PROTOCORE_ENABLE_*` is not always the gate. In protocol.h, the first one is around a
# single struct in the middle of the header. A shape pass that takes it as the gate moves it to the
# top, with the includes under it. ConnState and TcpEvt then exist only with observability on. The
# build names the types, and not the gate.
WRAPPED = """#ifndef P_H
#define P_H
#include "protocore_config.h"
#if PROTOCORE_ENABLE_P
typedef int T;
#if PROTOCORE_ENABLE_OBSERVABILITY
typedef int Obs;
#endif
typedef int U;
#endif
#endif
"""
check("the wrapping conditional is the gate", S.module_gate(WRAPPED) == "PROTOCORE_ENABLE_P")
# protocol.h's actual shape: an include guard, no module gate, and one ENABLE arm in the middle.
UNGATED = """#ifndef P_H
#define P_H
#include "protocore_config.h"
typedef int T;
#if PROTOCORE_ENABLE_OBSERVABILITY
typedef int Obs;
#endif
typedef int U;
#endif
"""
check("an arm that closes mid-file is not a gate", S.module_gate(UNGATED) == "")
# The golden header has no gate. Its source holds the gate.
check(
    "the golden's own gate is read",
    S.module_gate(
        io.open(
            S.__file__.rsplit(SHAPEAUDIT_PY, 1)[0] + "../../src/services/radio/zigbee/zigbee.c", encoding="utf-8"
        ).read()
    )
    == "PROTOCORE_ENABLE_ZIGBEE",
)
# A source has no include guard. Thus the body ends at EOF.
check(
    "a source's gate closes at the end of the file",
    S.module_gate('#include "protocore_config.h"\n#if PROTOCORE_ENABLE_P\nvoid f(void) {}\n#endif\n')
    == "PROTOCORE_ENABLE_P",
)
# ENABLE is the only family that gates a module. HAS is a capability arm inside one, a question
# about the board, and not about the module.
#
# NEED_ is not a gate family. gen_modules.py reads the gate of a module from its own source, and
# matches only PROTOCORE_ENABLE_\w+. Thus CMake cannot see a NEED_ gate, and the module goes into
# every target. A NEED_ name is an undefined macro, which evaluates to 0, and empties the file.
# Thus a check that takes one as a gate reads a mistake as a design.
check("NEED does not gate a module", S.module_gate(WRAPPED.replace("ENABLE_P", "NEED_P")) == "")
check(
    "HAS does not, even wrapping the body",
    S.module_gate(WRAPPED.replace("#if PROTOCORE_ENABLE_P", "#if PROTOCORE_HAS_BUS")) == "",
)
check("a file with no conditional at all has no gate", S.module_gate("void f(void) {}\n") == "")
# ONE rule, and not two. traits() must use module_gate, and must not find the gate again on its
# own. A second rule ("the first cond_open whose expr contains ENABLE_") disagrees with
# module_gate in both directions. It takes an inner ENABLE arm as a gate. It does not see
# `#if PROTOCORE_NEED_MODBUS` as a gate. Then modules read as ungated, `guarded` reports them,
# and includes_above_gate is the whole file. `includes placed` and `functions placed` then also
# report them.
d = design(WRAPPED, ".h")
check("the reader marks the gate, and traits reads that mark", sum(1 for e in d if e.get("is_gate")) == 1)
check(
    "the marked one is the wrapping conditional, not the inner arm",
    next(e["expr"] for e in d if e.get("is_gate")).startswith("PROTOCORE_ENABLE_P"),
)
check("an ungated file marks nothing", not any(e.get("is_gate") for e in design(UNGATED, ".h")))
check("and traits agrees it has no gate", S.traits(design(UNGATED, ".h"), "header")["gate_present"] is False)
print()

print("a check compares the golden's SHAPE, not its SIZE")
# The golden has four entries. A check must not compare the count of a module to that four. A
# module with twelve entries has the same design, and is only a bigger module. The defect is a
# declaration that NO table binds, for each count.
SIX_H = """#ifndef P_H
#define P_H
#include "protocore_config.h"
#if PROTOCORE_ENABLE_P
PROTOCORE_BEGIN_DECLS
typedef struct { %s } PNs;
%s
static const PNs P __attribute__((unused)) = {
%s
};
PROTOCORE_END_DECLS
#endif
#endif
"""
SIX_C = """#include "protocore_config.h"
#if PROTOCORE_ENABLE_P
#include "p/p.h"
PROTOCORE_BEGIN_DECLS
%s
PROTOCORE_END_DECLS
#endif
"""
NAMES = ["a", "b", "c", "d", "e", "f"]


def sized(names, extra_decl="", extra_def=""):
    """A golden-shaped module with `names` entries, plus anything else to declare and define."""
    h = SIX_H % (
        " ".join("void (*const %s)(embed_u8 *restrict work);" % n for n in names),
        "\n".join("void protocore_p_%s(embed_u8 *restrict work);" % n for n in names) + "\n" + extra_decl,
        "\n".join("    .%s = protocore_p_%s," % (n, n) for n in names),
    )
    c = SIX_C % (
        "\n".join("void protocore_p_%s(embed_u8 *restrict work) { (void)work; }" % n for n in names) + "\n" + extra_def
    )
    th = S.traits(design(h, ".h"), "header")
    tc = S.traits(design(c, ".c"), "source")
    S._cross(th, tc)
    return th, tc


def ask(name, th, tc, ident=None):
    return {n: a for n, a in S.answers(th, tc, gh, gc, ident or gid)}.get(name)


th, tc = sized(NAMES)
check("six entries is the same design as four, not a divergence", ask(NO_FLAT_DECLS, th, tc) is True)
check("and the six definitions behind them are placed", ask(FUNCTIONS_PLACED, th, tc) is True)
th, tc = sized(NAMES[:2])
check("two entries is the same design too", ask(NO_FLAT_DECLS, th, tc) is True)

# What the check is actually for.
th, tc = sized(
    NAMES,
    "void protocore_p_reset(embed_u8 *restrict work);",
    "void protocore_p_reset(embed_u8 *restrict work) { (void)work; }",
)
check("a declaration no table binds IS flat", ask(NO_FLAT_DECLS, th, tc) is False)
check("and its definition is unplaced", ask(FUNCTIONS_PLACED, th, tc) is False)
print()

print("an accessor for the module's own borrow is not a flat declaration")
# `embed_u8 *protocore_<x>_span(void)` cannot be a table entry. An entry takes the borrow and
# returns void. This returns the borrow, and takes nothing. Many modules publish one, for a caller
# with no own borrow. The check must not read them as flat, because an accessor has the wrong shape
# for a table entry.
th, tc = sized(NAMES, "embed_u8 *protocore_p_span(void);", "embed_u8 *protocore_p_span(void) { return 0; }")
check("the accessor is recognised", th["borrow_accessors"] == ["protocore_p_span"])
check("so the header is not flat", ask(NO_FLAT_DECLS, th, tc) is True)
check("and the definition is placed", ask(FUNCTIONS_PLACED, th, tc) is True)
# By SIGNATURE, and not by name. `protocore_span protocore_secure_span(size_t, size_t)` of mmgr is an
# arena allocator, and shares only the word with a borrow accessor.
th, tc = sized(
    NAMES,
    "protocore_span protocore_p_span(size_t n, size_t align);",
    "protocore_span protocore_p_span(size_t n, size_t align) { (void)n; (void)align; }",
)
check("a function merely NAMED _span is not one", th["borrow_accessors"] == [])
check("so it is still flat", ask(NO_FLAT_DECLS, th, tc) is False)
print()

print("the include placement check reads paths, and reads them from the raw text")
# The code mask blanks string literals with the comments. Thus the include paths must come from the
# raw text. If they come from the mask, every path is "". Two clauses then compare one list of empty
# strings to another, and answer yes for every module. They then verify only a count.
check("the golden's config include has a path", gh["includes_above_gate"] == [PROTOCORE_CONFIG_H])
check("and the trailing comment is not part of it", all("//" not in p for p in gc["includes_below_gate"]))


def placed(above, below):
    txt = SIX_H % (
        "void (*const a)(embed_u8 *restrict work);",
        "void protocore_p_a(embed_u8 *restrict work);",
        "    .a = protocore_p_a,",
    )
    txt = txt.replace('#include "protocore_config.h"\n', "".join('#include "%s"\n' % p for p in above))
    txt = txt.replace("PROTOCORE_BEGIN_DECLS", "".join('#include "%s"\n' % p for p in below) + "PROTOCORE_BEGIN_DECLS")
    th_ = S.traits(design(txt, ".h"), "header")
    S._cross(th_, gc)
    return ask(INCLUDES_PLACED, th_, gc)


# The gate exists, and thus a disabled module costs nothing. The code BELOW it is the dependency
# list of the module, and its length is the own business of the module. The header of the golden
# needs no other header, and the header of fe25519 needs ct_eq.h. That is the same placement. A
# clause must not compare the two below-gate lists for emptiness, because that contradicts the
# question of the check.
check("a dependency below the gate is placed correctly", placed([PROTOCORE_CONFIG_H], ["crypto/ct_eq/ct_eq.h"]) is True)
check("a header hoisted above the gate is not", placed(["shared/ip/ip.h", PROTOCORE_CONFIG_H], []) is False)
check("nor is a different header standing in for the config", placed(["mmgr/span/span.h"], []) is False)
# With no gate, `above` is the whole file, and the question has no subject. `guarded` is the check
# that reports an absent gate. A second report here makes one defect look like two.
ng = dict(gh, gate_present=False)
ngc = dict(gc, gate_present=False)
check("no gate at all is n/a, not no", ask(INCLUDES_PLACED, ng, ngc) is None)
check("and `guarded` still says no", ask("guarded", ng, ngc) is False)

# ... but only where the module can HAVE a gate. Most modules with no gate are the substrate that
# every build links: arena, span, physical, the mount registry. The config declares no
# PROTOCORE_ENABLE_* to gate them with. A question to them asks about something that does not exist.
# It also hides the real findings under them, and the count then gives no action.
no_flag = dict(gid, own_flag="")
check("ungated with no flag of its own is n/a", ask("guarded", ng, ngc, no_flag) is None)
check(
    "ungated WITH a flag is still a finding",
    ask("guarded", ng, ngc, dict(gid, own_flag="PROTOCORE_ENABLE_ZIGBEE")) is False,
)
check(
    "a gated module with a flag still passes",
    ask("guarded", gh, gc, dict(gid, own_flag="PROTOCORE_ENABLE_ZIGBEE")) is True,
)
# The exemption needs both halves. A module can have a gate on a flag that does NOT carry its name:
# mnt_ram behind PROTOCORE_ENABLE_MNT, tls_record behind PROTOCORE_ENABLE_TLS. It has no own_flag,
# and a gate. An n/a for it takes a yes away from a module that answers the question correctly.
check("gated on someone else's flag is a yes, not n/a", ask("guarded", gh, gc, no_flag) is True)
# The golden header has no gate. Thus the probe gives the header a gate, and takes the gate from the source.
check("gated in one file only is still a finding", ask("guarded", dict(gh, gate_present=True), ngc, no_flag) is False)
# The other checks do not take the exemption: a module with no flag still answers for its shape.
check("no flag does not excuse the rest", ask("namespace", gh, gc, no_flag) is True)
check("nor does it turn a real divergence n/a", ask(INCLUDES_PLACED, gh, gc, no_flag) is True)

# The flag lookup itself: read off the config and not assumed, and loose by choice.
check("the config's own flags are found", "PROTOCORE_ENABLE_ZIGBEE" in S.enable_flags())
check(
    "a module named by its file matches",
    S.own_flag_of(os.path.join(S.R, "src", "x", "zigbee.h")) == "PROTOCORE_ENABLE_ZIGBEE",
)
check(
    "a module named by its directory matches",
    S.own_flag_of(os.path.join(S.R, "src", "zigbee", "impl.h")) == "PROTOCORE_ENABLE_ZIGBEE",
)
check("substrate with no flag reports none", S.own_flag_of(os.path.join(S.R, "src", "mmgr", "arena", "arena.h")) == "")
print()

print("the reader at its edges")
check("a stray #endif opens no gate", S.module_gate("#endif\nint a;\n") == "")
check(
    "an open outer #if bounds no guard",
    S.module_gate("#if A\n#if PROTOCORE_ENABLE_X\n#endif\n") == "PROTOCORE_ENABLE_X",
)
saved = (S.CONFIG_HEADERS, S._ENABLE_FLAGS)
S.CONFIG_HEADERS, S._ENABLE_FLAGS = ("src/absent_config.h", "src/protocore_config.h"), None
check("a config header that is absent adds no flag", "PROTOCORE_ENABLE_ZIGBEE" in S.enable_flags())
S.CONFIG_HEADERS, S._ENABLE_FLAGS = saved
text = "extern Foo bar;\nextern int arr[4];\nextern int;\nextern int a[\nextern x];\n"
check(
    "externs: a name, an array, no name, and a head inside the tail of another",
    S.externs(text)
    == [(0, "Foo", "bar"), (text.index("extern int arr"), "int", "arr"), (text.index("extern int a["), "int", "a")],
)
check("a split keeps nested commas", S._top_level_split("a, f(b, c), {d, e}") == ["a", " f(b, c)", " {d, e}"])
check("an open brace and an open paren run to the end", (S._close_brace("{ ", 0), S.close_paren("( ", 0)) == (2, 2))
kinds = [
    d["kind"]
    for d in design(
        "#if A\n#elif B\n#else\n#endif\n#error stop\n#pragma once\nPROTOCORE_X_HOT\n"
        "typedef struct Foo Foo;\ntypedef enum Bar Baz;\nvoid f(void)\n{\n}\n",
        ".h",
    )
]
check(
    "each directive and an alias typedef",
    all(k in kinds for k in ("cond_elif", "cond_else", "error", "pragma", "attribute"))
    and kinds.count("typedef_alias") == 2,
)
d = design(
    "typedef struct\n{\nint f(int a) { }\nint g(int b);\nint obj;\n} T;\n"
    "return h(x) {\n}\nreturn k(y);\nreturn q;\nextern Foo bar;\n"
    'void e(void)\n{\n    FooV.update_args->len = 1;\n    embed_u8 msg[6] = "hello";\n    embed_u32 w[4];\n}\n'
)
check("a function in a record is a member", [x["name"] for x in one(d, "function")] == ["e"])
check("a keyword head is not a prototype or an object", one(d, "prototype") == [] and one(d, "object") == [])
check("an extern is an element", [(x["type"], x["name"]) for x in one(d, "extern")] == [("Foo", "bar")])
check("an access through the args record is depth one", one(d, "deep_ns_access") == [])
check(
    "a local array from a string literal is not storage", [x["name"] for x in one(d, "function")[0]["locals"]] == ["w"]
)
d = design("#ifndef PROTOCORE_ENABLE_X\nint a;\n#endif\n", ".h")
check("a gate of #ifndef marks no #if", not any(x.get("is_gate") for x in d))
check("a name with no role suffix is a type", S._role("Thing") == "type")
check("a function pointer after another paren", S.fnptr_member("x (*a + 1) (*f)(int)") == ("x (*a + 1) ", "f", "int"))
check("enum members", S._members("A = 1, B,", "enum") == ["A", "B"])
check(
    "a member with no name is skipped",
    S._members("int (x); int y", "struct") == [{"name": "y", "fnptr": False, "type": "int"}],
)
check("a trailing comma adds no parameter", S._params("int a, ") == ["int a"])
regions = S._region_alignment(
    [
        {"name": "A_BYTES", "body": "((embed_u8 *)(void *)(w + A_OFF_X))"},
        {"name": "A_WORDS", "body": "((embed_u32 *)(void *)(w + 4u))"},
        {"name": "A_PLAIN", "body": "(w)"},
    ],
    [{"text": 'static_assert(SIZE % _Alignof(embed_u32) == 0, "");'}],
)
check(
    "a byte region needs no alignment, and a size assert covers no region",
    regions == {"cast_regions": ["A_WORDS->embed_u32@"], "cast_regions_unaligned": ["A_WORDS->embed_u32@"]},
)
saved = S.CHECKS
S.CHECKS = [("boom", "q", lambda h, c, gh_, gc_: [][1])]
check("a check that raises answers n/a", S.answers(gh, gc, gh, gc) == [("boom", None)])
S.CHECKS = saved
print()

print("the program, over the golden and a tree under build/")
import contextlib  # noqa: E402
import runpy  # noqa: E402
import shutil  # noqa: E402

TREE = "build/shapeaudit_test/tree"
WHERE = os.path.join(S.R, TREE.replace("/", os.sep))
shutil.rmtree(WHERE, ignore_errors=True)


def put_tree(rel, data):
    path = os.path.join(WHERE, rel.replace("/", os.sep))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))


for name in ("a", "b", "c", "d"):
    put_tree("flat/%s.h" % name, "int %s_value;\n" % name)
put_tree("bad/bad.h", b"\xff\xfe not utf-8\n")
golden_dir = os.path.dirname(os.path.join(S.R, S.GOLDEN))
for name in ("zigbee.h", "zigbee.c"):
    with open(os.path.join(golden_dir, name), encoding="utf-8") as fh:
        put_tree("copy/" + name, fh.read())


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = S.main(list(argv))
    return code, out.getvalue()


code, out = run("design", S.GOLDEN)
check("design prints the identity of the golden", code == 0 and '"module": "zigbee"' in out)
code, out = run("diff", S.GOLDEN, "src/network_drivers/application/http_range/http_range.h")
check("the golden does not diverge from itself", code == 0 and "[zigbee]\n   golden\n" in out)
check(
    "another module diverges",
    "src/network_drivers/application/http_range/http_range.h  [http_range]\n   header " in out,
)
code, out = run("diff", TREE + "/flat/a.h")
check("a header with no source diverges on the source", "   source  exists" in out)
code, out = run("selfcheck")
check("the golden passes each check", code == 0 and "0 the golden itself fails" in out)
code, out = run("check", S.GOLDEN, TREE + "/flat/a.h")
check("check answers yes for the golden", code == 0 and "   NO " not in out.split(TREE)[0])
check("check answers n/a for a header with no source", "   ---" in out)
code, out = run("families", TREE, "--quiet")
check("the tree has three families and an unreadable module", "6 modules in 3 families" in out and "UNREADABLE" in out)
check("a quiet family lists three and counts the rest", "         ... and 1 more" in out)
check("the copy of the golden answers yes to each check", "answers YES to every check" in out)
code, out = run("families", TREE)
check("a loud family lists each module", TREE + "/flat/d.h" in out and "... and" not in out)
put_tree("pair/pair.h", "int pair_value(void);\n")
put_tree("pair/pair.c", "int pair_value(void)\n{\n    return 1;\n}\n")
code, out = run("families", TREE + "/pair")
check("a module with a source says no to a check", "      NO  " in out)
code, out = run("families", os.path.dirname(S.GOLDEN))
check("the golden is not a module of its own census", "0 modules in 0 families" in out)
saved = S.read_tree
S.read_tree = lambda roots: ([], {}) if roots == ["src"] else None
code, out = run()
S.read_tree = saved
check("a bare run is the census of src", code == 0 and "0 modules in 0 families" in out)
code, out = run("nope")
check("an unknown command prints the usage", code == 2 and "shapeaudit.py design" in out)
old = sys.argv
sys.argv = [SHAPEAUDIT_PY, "selfcheck"]
try:
    with contextlib.redirect_stdout(io.StringIO()):
        runpy.run_path(S.__file__, run_name="__main__")
    exit_code = None
except SystemExit as stop:
    exit_code = stop.code
finally:
    sys.argv = old
check("it runs as a program", exit_code == 0)
print()

print("FAILURES: %d" % FAIL)
sys.exit(1 if FAIL else 0)
