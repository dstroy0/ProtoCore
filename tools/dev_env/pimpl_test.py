"""Self-test for pimpl.py: an Internal-handle module becomes the golden.

The scan and the call-site pass read files under build/pimpl_test/.
"""

import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pimpl  # noqa: E402

WORK = os.path.join(pimpl.R, "build", "pimpl_test")

HDR = """/**
 * @file foo.h
 * @brief What this module is.
 */

#ifndef X_H
#define X_H
#include "protocore_config.h"
#if PROTOCORE_ENABLE_FOO

/** @brief What find takes. */
typedef struct
{
    const char *key;
} FooFindArgs;

/** @brief The state and the calls that reach it. */
struct FooInternal;

/**
 * @var FooNs::slot   the slot a call acts on
 * @var FooNs::internal   the state and the calls that reach it
 */
typedef struct
{
    uint8_t slot;
    proto_bool ok;

    void (*init)(struct FooInternal *ctx);
    void (*find)(struct FooInternal *ctx);

    struct FooInternal *internal;
} FooNs;

extern FooNs Foo;

#endif
#endif
"""

SRC = """struct FooStorage
{
    uint8_t table[4];
    uint8_t count;
};

struct FooInternal
{
    struct FooStorage *store;
    FooNs *ns;
    uint16_t frag_size;
};

static struct FooStorage s_store;

static struct FooInternal s_foo = {.store = &s_store, .ns = &Foo, .frag_size = 7};

static void init(struct FooInternal *restrict ctx)
{
    (void)ctx;
    ctx->store->count = 0;
}

static void find(struct FooInternal *restrict ctx)
{
    ctx->ns->ok = ctx->store->count > 0 && ctx->frag_size != 0;
}

FooNs Foo = {.init = init, .find = find, .internal = &s_foo};
"""

FAIL = 0


def check(name, cond):
    global FAIL
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        FAIL += 1


spec = {
    "module": "foo",
    "ns": "FooNs",
    "object": "Foo",
    "internal": "FooInternal",
    "storage": "FooStorage",
    "gate": "PROTOCORE_ENABLE_FOO",
    "borrow": "PROTOCORE_FOO_BORROW",
    "entries": ["init", "find"],
}

h = pimpl.convert_header(HDR, spec)
s = pimpl.convert_source(SRC, spec)
print(h)
print("=" * 70)
print(s)

check("header entries take the borrow", "void (*const init)(uint8_t *restrict work);" in h)
check("header drops the handle member", "struct FooInternal *internal;" not in h)
check("header drops the forward declaration", "struct FooInternal;" not in h)
# The optional doc block above that declaration must not start at the @file comment of the file.
# If it did, the pass would also remove the include guard, the gate and each args struct.
check("the file's own doc block stays", "@file foo.h" in h)
check("the include guard and the gate stay", "#ifndef X_H" in h and "#if PROTOCORE_ENABLE_FOO" in h)
check("the args struct between them stays", "} FooFindArgs;" in h)
check("the declaration's own doc block goes with it", "the calls that reach it. */" not in h)
check("header declares the span accessor", "uint8_t *protocore_foo_span(void);" in h)

check("context merges storage and carried state", "uint8_t table[4];" in s and "uint16_t frag_size;" in s)
check("context drops the two indirections", "FooStorage *store;" not in s and "FooNs *ns;" not in s)
check("offset emitted", "#define FOO_OFF_CTX 0u" in s)
check("assert against the borrow", "sizeof(FooCtx) <= PROTOCORE_FOO_BORROW" in s)
check("store reads go through the borrow", "FOO_CTX(work)->count" in s)
check("carried state goes through the borrow", "FOO_CTX(work)->frag_size" in s)
check("ns writes go to the namespace", "Foo.ok =" in s)
check("entry signatures take the borrow", "static void init(uint8_t *restrict work)" in s)
check("(void)ctx becomes (void)work", "(void)work;" in s and "(void)ctx;" not in s)
check("the file-statics are gone", "static struct FooStorage" not in s and "static struct FooInternal" not in s)
check("the namespace drops .internal", ".internal" not in s)
check("the span accessor is defined", "uint8_t *protocore_foo_span(void)" in s)


def put(rel, text):
    path = os.path.join(WORK, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def refused(call, *args):
    try:
        call(*args)
    except SystemExit as stop:
        return str(stop)
    return ""


shutil.rmtree(WORK, ignore_errors=True)

src = "a { b { c } '}' } d"
check("a block skips a nested pair and a literal", src[slice(*pimpl._block(src, 2))] == " b { c } '}' ")
check("a struct that is absent gives no fields", pimpl._struct_fields(SRC, "Absent") == (None, None, None))

GATES = "#endif\n#ifndef X_H\n#if PROTOCORE_ENABLE_FOO\n#ifdef Y\n#endif\n#if (Z)\n#if OTHER\n#endif\n#endif\n#endif\n"
head = put("src/foo/foo_cache.h", GATES + HDR.replace("#ifndef X_H\n", "", 1))
got = pimpl.scan(head)
check(
    "the scan reads the shape of the header",
    got
    == {
        "module": "foo",
        "ns": "FooNs",
        "object": "Foo",
        "internal": "FooInternal",
        "storage": "FooStorage",
        "gate": "PROTOCORE_ENABLE_FOO",
        "borrow": "PROTOCORE_FOO_BORROW",
        "header": "build/pimpl_test/src/foo/foo_cache.h",
        "source": "build/pimpl_test/src/foo/foo_cache.c",
        "entries": ["init", "find"],
    },
)
camel = put("src/foo/camel.h", "extern BarBazNs BarBaz;\nvoid (*const go)(struct BarBazInternal *ctx);\n")
check(
    "a camel object gives a snake module and no gate",
    (pimpl.scan(camel)["module"], pimpl.scan(camel)["gate"]) == ("bar_baz", None),
)
check("a header with no extern is refused", "no `extern" in refused(pimpl.scan, put("src/none.h", "int a;\n")))
check(
    "a header whose entries take no handle is refused",
    "do not take a struct" in refused(pimpl.scan, put("src/plain.h", "extern FooNs Foo;\n")),
)

check(
    "a source without the two structs is refused",
    "could not read struct" in refused(pimpl.convert_source, "int a;\n", spec),
)
POOLED = SRC.replace("static struct FooStorage s_store;\n", "")
check("a source with no file-static is refused", "REFUSED" in refused(pimpl.convert_source, POOLED, spec))
LEAN = SRC.replace("    uint16_t frag_size;\n", "    // a note\n\n").replace("FooNs Foo = ", "FooNs Foo2 = ")
lean = pimpl.convert_source(LEAN, spec)
check(
    "a handle with no state adds none", "uint16_t frag_size;" not in lean and "a note" not in lean.split("} FooCtx;")[0]
)
check("a source with no namespace definition gets no span", "protocore_foo_span" not in lean)

put("tree/a.c", "x = Foo.init(Foo.internal); // Foo.internal\ny = Foo.find(Foo.internal);\n")
put("tree/b.h", "int b; // Foo.internal\n")
put("tree/c.c", "int c;\n")
put("tree/d.txt", "Foo.internal\n")
put("tree/e.c", "z = Foo.internal_count; w = MyFoo.internal;\n")
written = {}
total, files = pimpl.convert_calls(spec, [os.path.join(WORK, "tree")], lambda p, text: written.update({p: text}))
check("the call sites change through emit", total == 2 and [n for _, n in files] == [2])
check(
    "only code changes",
    list(written.values())
    == ["x = Foo.init(protocore_foo_span()); // Foo.internal\ny = Foo.find(protocore_foo_span());\n"],
)
check(
    "emit writes nothing on its own", "Foo.internal" in open(os.path.join(WORK, "tree", "a.c"), encoding="utf-8").read()
)

print("\nFAILURES: %d" % FAIL)
sys.exit(1 if FAIL else 0)
