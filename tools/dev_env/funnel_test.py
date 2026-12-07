"""Self-test for funnel.py: the context lands in the borrow, and helpers reach it the right way."""

import sys

sys.path.insert(0, __file__.rsplit("funnel_test.py", 1)[0])
from codemask import code_mask  # noqa: E402
from funnel import FUNC, _shared_body_start, _take_span, _thread, find_context, funnel, void_work_line  # noqa: E402

SRC = """typedef struct
{
    int n;
    int is_client[4];
} FooCtx;
static FooCtx s_foo;

static void cb_hit(uint8_t ws_id)
{
    s_foo.is_client[ws_id] = 1;
}

static int helper(int x)
{
    return s_foo.n + x;
}

static void foo_begin(uint8_t *restrict work)
{
    (void)work;
    s_foo.n = helper(2);
    on_ws("/p", cb_hit);
}
"""

FAIL = 0


def check(name, cond):
    global FAIL
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        FAIL += 1


notes = []
out = funnel(SRC, "foo", "PROTOCORE_FOO_BORROW", notes)
print(out)
print("notes:", notes)
print()

check("offset emitted", "#define FOO_OFF_CTX 0u" in out)
check("assert against the borrow", "sizeof(FooCtx) <= PROTOCORE_FOO_BORROW" in out)
check("region macro emitted", "#define FOO_CTX(w)" in out)
check("the file-static is gone", "static FooCtx s_foo;" not in out)
check("reads go through the borrow", "FOO_CTX(work)->n" in out)

check("plain helper takes the borrow", "static int helper(uint8_t *restrict work, int x)" in out)
check("its call site passes it", "helper(work, 2)" in out)

check("callback keeps its signature", "static void cb_hit(uint8_t ws_id)" in out)
check("callback takes the span", "uint8_t *restrict work = protocore_foo_span();" in out)
check("callback refuses a null span", "if (work == NULL)" in out)
check("its address is still passed bare", 'on_ws("/p", cb_hit);' in out)

check("(void)work dropped where work is read", "(void)work;" not in out)

# A caller that only passes the borrow on still needs one. A helper that takes the borrow puts
# `work` into its callers. Thus each caller up the chain must take the borrow too.
CHAIN = (
    "typedef struct\n{\n    int n;\n} BarCtx;\n"
    "static BarCtx s_bar;\n\n"
    "static int inner(int k)\n{\n    return s_bar.n + k;\n}\n\n"
    "static int middle(int k)\n{\n    return inner(k);\n}\n\n"
    "static int outer(int k)\n{\n    return middle(k);\n}\n"
)
chain = funnel(CHAIN, "bar", "PROTOCORE_BAR_BORROW", [])
print()
check("chain: the helper takes the borrow", "static int inner(uint8_t *restrict work, int k)" in chain)
check("chain: its caller takes it too", "static int middle(uint8_t *restrict work, int k)" in chain)
check("chain: and its caller's caller", "static int outer(uint8_t *restrict work, int k)" in chain)
check("chain: both call sites pass it", "inner(work, k)" in chain and "middle(work, k)" in chain)

# An initialized context is state, and its default would be lost in a zeroed borrow: seen, and
# refused, and not reported as a module that holds nothing.
INIT = (
    "typedef struct\n{\n    const char *prefix;\n} GwCtx;\n"
    'static GwCtx s_gw = {.prefix = "pc"};\n\n'
    "static int rd(void)\n{\n    return s_gw.prefix[0];\n}\n"
)
inotes = []
iout = funnel(INIT, "gw", "PROTOCORE_GW_BORROW", inotes)
print()
check("initialized context is seen as state", "no file-static context" not in " ".join(inotes))
check("initialized context is refused", any(n.startswith("REFUSED:") for n in inotes))
check("and the file is left alone", iout == INIT)

# A vendor callback whose signature changed between SDK versions is two heads in `#if` / `#else`
# arms over ONE body. espnow's on_recv has that shape. The borrow must come one time, after the
# #endif. A borrow inside one arm is a redefinition in one build and is absent in the other.
ARMS = """\
typedef struct
{
    int n;
} FooCtx;
static FooCtx s_foo;

void reg(void);

#if SDK >= 5
static void on_recv(const info_t *info, const uint8_t *d, int len)
{
    const uint8_t *mac = info->addr;
#else
static void on_recv(const uint8_t *mac, const uint8_t *d, int len)
{
#endif
    s_foo.n += len;
    (void)mac;
    (void)d;
}

void reg(void)
{
    register_cb(on_recv);
}
"""
anotes = []
aout = funnel(ARMS, "foo", "PROTOCORE_FOO_BORROW", anotes)
print()
check("two-arm callback takes the span once", aout.count("uint8_t *restrict work = protocore_foo_span();") == 1)
check("and it lands after the #endif", aout.index("protocore_foo_span();") > aout.index("#endif"))
check("both heads keep their signature", aout.count("static void on_recv(") == 2)
check("the shared body reads through the borrow", "FOO_CTX(work)->n += len" in aout)

print("\nfind_context: what is not the module's context")
check(
    "the Internal instance is the handle, not state",
    find_context("static struct FooInternal s_h = {.ns = &Foo};\n") is None,
)
check("the span holder is not state either", find_context("static FooOwnCtx s_own;\n") is None)
_m = find_context("static struct FooInternal s_h = {.ns = &Foo};\nstatic FooCtx s_foo;\n")
check("a context past the handle is still the one found", _m is not None and _m.group("name") == "s_foo")

print("\nthe edges of each step")
check("no context, no change", funnel("int x;\n", "foo", "B", notes) == "int x;\n")
check("and a note says so", notes[-1] == "no file-static context to funnel")

SEEDED = "typedef struct\n{\n    int n;\n} GwCtx;\nstatic GwCtx s_gw = {.n = 3};\n\nstatic int rd(void)\n{\n    return s_gw.n;\n}\n"
snotes = []
sout = funnel(SEEDED, "gw", "PROTOCORE_GW_BORROW", snotes, stated=("n",))
check("a stated default lets the move go on", "GW_CTX(work)->n" in sout and not snotes[0].startswith("REFUSED"))

SPACED = (
    "typedef struct\n{\n    int n;\n} FooCtx;\nstatic FooCtx s_foo;\n\n"
    "static int cb(int k)\n{\n    return s_foo.n + k;\n}\n\n"
    "static int helper(int k)\n{\n    return s_foo.n + k;\n}\n\n"
    "void reg(void)\n{\n    hook(cb );\n    helper( /* k */ 2);\n}\n"
)
pnotes = []
pout = funnel(SPACED, "foo", "PROTOCORE_FOO_BORROW", pnotes)
check("a name before a space and a comma is a callback", "int cb(int k)" in pout)
check("a callback that returns a value gets a note", any("cb returns int" in n for n in pnotes))
check("a call with a comment in it takes the borrow", "helper(work,  /* k */ 2)" in pout)

check("_thread leaves a file without the name", _thread("int x;\n", "gone", code_mask("int x;\n")) == "int x;\n")
two = "static void a(void)\n{\n}\n"
check("_take_span leaves a file without the name", _take_span(two, "gone", "foo", code_mask(two), []) == two)

LONE = "#if X\nstatic void a(void)\n{\n#else\nstatic void b(void)\n{\n#endif\n    run();\n}\n"
lf = [g for g in FUNC.finditer(LONE) if g.group("name") == "a"][0]
check("an #else arm without the name keeps one head", _shared_body_start(LONE, lf, "a") == lf.end())
OPEN = "#if X\nstatic void a(void)\n{\n#else\nstatic void a(void)\n{\n"
of = [g for g in FUNC.finditer(OPEN) if g.group("name") == "a"][0]
check("an #else arm with no #endif keeps one head", _shared_body_start(OPEN, of, "a") == of.end())

check("a (void)work with code after it on the line stays", void_work_line("(void)work; x();\n") is None)
check("the next one on a line of its own goes", void_work_line("(void)work; x();\n  (void)work;\n") == (17, 31))

LINKS = 70
CHAIN64 = "typedef struct\n{\n    int n;\n} BarCtx;\nstatic BarCtx s_bar;\n\n"
CHAIN64 += "static int f0(int k)\n{\n    return s_bar.n + k;\n}\n"
for link in range(1, LINKS):
    CHAIN64 += "\nstatic int f%d(int k)\n{\n    return f%d(k);\n}\n" % (link, link - 1)
long_out = funnel(CHAIN64, "bar", "PROTOCORE_BAR_BORROW", [])
check("the scan stops after 64 passes", "static int f63(uint8_t *restrict work, int k)" in long_out)
check("and a link past them keeps its head", "static int f69(int k)" in long_out)

print("\nFAILURES: %d" % FAIL)
sys.exit(1 if FAIL else 0)
