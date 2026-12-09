import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8")
import nsconv as N

NS_ARGS_A_A = "Ns.args.a = a;"
NS_ENTRY = "Ns.entry(w);"
NS_OK = "Ns.ok"
NS_PTR = "Ns.ptr"
OLD_CALL = "old_call("

fails = 0


def eq(name, got, want):
    global fails
    if got != want:
        fails += 1
        print("FAIL %s\n  got:  %r\n  want: %r" % (name, got, want))
    else:
        print("ok   %s" % name)


# 1. A ')' inside a string literal must not close the call. If it does, the pass cuts gcm(key) short.
s = 'f(a, ")", b)'
eq("literal paren", s[2 : N.close_paren(s, 2) - 1], 'a, ")", b')

# 2. A ',' inside a literal does not split the arguments.
eq("literal comma", N.split_args('a, "x,y", b'), ["a", '"x,y"', "b"])

# 3. a nested call keeps its own parens
eq("nested call", N.split_args("gcm(key), n12, NULL"), ["gcm(key)", "n12", "NULL"])

# 4. an escaped quote does not end the literal
eq("escaped quote", N.split_args('"a\\"b,c", d'), ['"a\\"b,c"', "d"])

# 5. the statement start of a call on a macro CONTINUATION line is the macro, not the line
src = (
    "void t(void)\n"
    "{\n"
    "    TEST_ASSERT_EQUAL_HEX16(TLS_VERSION_1_3,\n"
    "                            old_call(a, b));\n"
    "}\n"
)
pos = src.index("old_call")
eq(
    "stmt start crosses the macro line",
    src[N.statement_start(src, pos) :].split("\n")[0].strip(),
    "TEST_ASSERT_EQUAL_HEX16(TLS_VERSION_1_3,",
)

# 6. The rewrite of that call puts the staging ABOVE the assert, and keeps the value inside it.
end = N.close_paren(src, pos + len(OLD_CALL))
out = N.rewrite(src, pos, end, [NS_ARGS_A_A, "Ns.args.b = b;", NS_ENTRY], "Ns.value")
eq(
    "hoist above the assert",
    out,
    "void t(void)\n"
    "{\n"
    "    Ns.args.a = a;\n"
    "    Ns.args.b = b;\n"
    "    Ns.entry(w);\n"
    "    TEST_ASSERT_EQUAL_HEX16(TLS_VERSION_1_3,\n"
    "                            Ns.value);\n"
    "}\n",
)

# 7. a call that IS the statement loses its ';' and leaves only staging
src2 = "void t(void)\n{\n    old_call(a, b);\n}\n"
pos2 = src2.index("old_call")
end2 = N.close_paren(src2, pos2 + len(OLD_CALL))
eq(
    "bare statement",
    N.rewrite(src2, pos2, end2, [NS_ARGS_A_A, NS_ENTRY], "Ns.value"),
    "void t(void)\n{\n    Ns.args.a = a;\n    Ns.entry(w);\n}\n",
)

# 8. a call used as a loop condition keeps the loop's shape (staging hoisted above the whole 'while')
src3 = "void t(void)\n{\n    while ((n = old_call(a)) > 0)\n    {\n    }\n}\n"
pos3 = src3.index("old_call")
end3 = N.close_paren(src3, pos3 + len(OLD_CALL))
try:
    N.rewrite(src3, pos3, end3, [NS_ENTRY], "Ns.n")
    eq("loop condition refused", "converted", "refused")
except ValueError:
    eq("loop condition refused", "refused", "refused")

# 9. A comment at the end of the PREVIOUS statement is text. The statement starts on the line of the
# call. Thus the staging does not go above the statement before it.
src4 = "void t(void)\n{\n    fill(1); // the oldest slot\n\n    old_call(a);\n}\n"
pos4 = src4.index("old_call")
end4 = N.close_paren(src4, pos4 + len(OLD_CALL))
eq(
    "trailing comment does not move the statement start",
    N.rewrite(src4, pos4, end4, [NS_ARGS_A_A, NS_ENTRY], NS_OK),
    "void t(void)\n{\n    fill(1); // the oldest slot\n\n    Ns.args.a = a;\n    Ns.entry(w);\n}\n",
)

# 10. A block comment between the two statements does not move it either.
src5 = "void t(void)\n{\n    fill(1);\n    /* the oldest slot */\n    old_call(a);\n}\n"
pos5 = src5.index("old_call")
end5 = N.close_paren(src5, pos5 + len(OLD_CALL))
eq(
    "block comment does not move the statement start",
    N.rewrite(src5, pos5, end5, [NS_ENTRY], NS_OK),
    "void t(void)\n{\n    fill(1);\n    /* the oldest slot */\n    Ns.entry(w);\n}\n",
)

# 11. The tool refuses a call inside a macro that evaluates its argument again. Above DBENCH_OP, the
# bench times an addition and calls the entry one time.
src6 = 'void t(void)\n{\n    DBENCH_OP("x", 200000, sink += old_call(a));\n}\n'
pos6 = src6.index("old_call")
end6 = N.close_paren(src6, pos6 + len(OLD_CALL))
try:
    N.rewrite(src6, pos6, end6, [NS_ENTRY], "Ns.n")
    eq("repeating macro refused", "converted", "refused")
except ValueError:
    eq("repeating macro refused", "refused", "refused")

# 11a. The tool refuses the right operand of ||. In `if (!r8(REG, &irq) || !old_call(irq))`, the left
# operand fills irq and the right operand reads it. Thus a moved call sees the value from before the read.
src6a = "void t(void)\n{\n    if (!r8(REG, &irq) || !old_call(irq))\n    {\n        return;\n    }\n}\n"
pos6a = src6a.index("old_call")
end6a = N.close_paren(src6a, pos6a + len(OLD_CALL))
try:
    N.rewrite(src6a, pos6a, end6a, [NS_ENTRY], NS_OK)
    eq("short-circuit right operand refused", "converted", "refused")
except ValueError:
    eq("short-circuit right operand refused", "refused", "refused")

# 11a2. and && the same way
src6c = "void t(void)\n{\n    if (ready() && old_call(a))\n    {\n        return;\n    }\n}\n"
pos6c = src6c.index("old_call")
end6c = N.close_paren(src6c, pos6c + len(OLD_CALL))
try:
    N.rewrite(src6c, pos6c, end6c, [NS_ENTRY], NS_OK)
    eq("short-circuit && right operand refused", "converted", "refused")
except ValueError:
    eq("short-circuit && right operand refused", "refused", "refused")

# 11a3. The LEFT operand has no operand before it that gates it. Thus it still converts.
src6d = "void t(void)\n{\n    if (old_call(a) || fallback())\n    {\n        return;\n    }\n}\n"
pos6d = src6d.index("old_call")
end6d = N.close_paren(src6d, pos6d + len(OLD_CALL))
eq(
    "short-circuit left operand still converts",
    N.rewrite(src6d, pos6d, end6d, [NS_ENTRY], NS_OK),
    "void t(void)\n{\n    Ns.entry(w);\n    if (Ns.ok || fallback())\n    {\n        return;\n    }\n}\n",
)

# 11a4. A conditional operator gates its branches too, and a miss of it is worse than a miss of `&&`.
# The staging for the second branch goes INTO the middle of the expression. Then
# `return algo == CMAC ? verify_cmac(...) : verify(...)` does not compile, and the half that parses
# runs verify_cmac always.
for label, src6e in (
    ("ternary true branch refused", "void t(void)\n{\n    return c ? old_call(a) : other(a);\n}\n"),
    ("ternary false branch refused", "void t(void)\n{\n    return c ? other(a) : old_call(a);\n}\n"),
):
    pos6e = src6e.index("old_call")
    end6e = N.close_paren(src6e, pos6e + len(OLD_CALL))
    try:
        N.rewrite(src6e, pos6e, end6e, [NS_ENTRY], NS_OK)
        eq(label, "converted", "refused")
    except ValueError:
        eq(label, "refused", "refused")

# 11a5. a label's colon is not a conditional's. Thus a call after one still converts
src6f = "void t(void)\n{\n    goto done;\ndone:\n    old_call(a);\n}\n"
pos6f = src6f.index("old_call")
end6f = N.close_paren(src6f, pos6f + len(OLD_CALL))
eq(
    "a label colon does not refuse the call under it",
    N.rewrite(src6f, pos6f, end6f, [NS_ENTRY], NS_OK),
    "void t(void)\n{\n    goto done;\ndone:\n    Ns.entry(w);\n}\n",
)

# 11b. DBENCH_BULK gives its expr to the same DBENCH_CYCLES loop. A miss of it moves the entry above
# the bench, and the bench then times `sink += Ns.n`.
src6b = 'void t(void)\n{\n    DBENCH_BULK("x", 50000, 21, sink += old_call(a));\n}\n'
pos6b = src6b.index("old_call")
end6b = N.close_paren(src6b, pos6b + len(OLD_CALL))
try:
    N.rewrite(src6b, pos6b, end6b, [NS_ENTRY], "Ns.n")
    eq("DBENCH_BULK refused", "converted", "refused")
except ValueError:
    eq("DBENCH_BULK refused", "refused", "refused")

# 12. and a TEST_ASSERT, which evaluates its argument once, is still converted
src7 = "void t(void)\n{\n    TEST_ASSERT_EQUAL_INT(3, old_call(a));\n}\n"
pos7 = src7.index("old_call")
end7 = N.close_paren(src7, pos7 + len(OLD_CALL))
eq(
    "single-evaluation macro still converts",
    N.rewrite(src7, pos7, end7, [NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    Ns.entry(w);\n    TEST_ASSERT_EQUAL_INT(3, Ns.n);\n}\n",
)

# 13. A `#if` / `#endif` bounds the arm. A walk back past both puts the staging in the PREVIOUS arm.
# The call then runs under the gate of another capability, and the read runs under none.
src8 = "void t(void)\n{\n#if A\n    reg(one());\n#endif\n#if B\n    reg(old_call());\n#endif\n}\n"
pos8 = src8.index("old_call")
end8 = N.close_paren(src8, pos8 + len(OLD_CALL))
eq(
    "staging stays inside its own #if arm",
    N.rewrite(src8, pos8, end8, [NS_ENTRY], NS_PTR),
    "void t(void)\n{\n#if A\n    reg(one());\n#endif\n#if B\n    Ns.entry(w);\n    reg(Ns.ptr);\n#endif\n}\n",
)

# 13b. The first statement of an arm has only the directive directly above it.
src8b = "void t(void)\n{\n#if B\n    reg(old_call());\n#endif\n}\n"
pos8b = src8b.index("old_call")
end8b = N.close_paren(src8b, pos8b + len(OLD_CALL))
eq(
    "first statement in an arm hoists below the #if",
    N.rewrite(src8b, pos8b, end8b, [NS_ENTRY], NS_PTR),
    "void t(void)\n{\n#if B\n    Ns.entry(w);\n    reg(Ns.ptr);\n#endif\n}\n",
)

# 13c. a plain statement above the call is still where the staging goes: a directive is a boundary,
# not a magnet
src8c = "void t(void)\n{\n    int a = 1;\n    reg(old_call());\n}\n"
pos8c = src8c.index("old_call")
end8c = N.close_paren(src8c, pos8c + len(OLD_CALL))
eq(
    "no directive, no change",
    N.rewrite(src8c, pos8c, end8c, [NS_ENTRY], NS_PTR),
    "void t(void)\n{\n    int a = 1;\n    Ns.entry(w);\n    reg(Ns.ptr);\n}\n",
)

# 14. One statement becomes several. Thus a control head with no brace must get one. Without it, the
# `else` keeps only the first staging line, and the other lines run always. In dtls_conn, that
# writes the X.509 certificate over the RawPublicKey one.
src9 = "void t(void)\n{\n    if (rpk)\n    {\n        x = 1;\n    }\n    else\n        n = old_call(a);\n}\n"
pos9 = src9.index("old_call")
end9 = N.close_paren(src9, pos9 + len(OLD_CALL))
eq(
    "braceless else gains a brace",
    N.rewrite(src9, pos9, end9, [NS_ARGS_A_A, NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    if (rpk)\n    {\n        x = 1;\n    }\n    else\n{\n        Ns.args.a = a;\n"
    "        Ns.entry(w);\n        n = Ns.n;\n        }\n}\n",
)

# 14a. a `#endif` between the head and its body does not hide the head
src9a = "void t(void)\n{\n    if (r)\n    {\n        x = 1;\n    }\n    else\n#endif\n        n = old_call(a);\n}\n"
pos9a = src9a.index("old_call")
end9a = N.close_paren(src9a, pos9a + len(OLD_CALL))
eq(
    "brace lands past the #endif",
    N.rewrite(src9a, pos9a, end9a, [NS_ARGS_A_A, NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    if (r)\n    {\n        x = 1;\n    }\n    else\n#endif\n{\n        Ns.args.a = a;\n"
    "        Ns.entry(w);\n        n = Ns.n;\n        }\n}\n",
)

# 14b. A braceless `if` body is one statement to statement_start. If the staging goes ABOVE the head,
# the call runs for each value of the condition.
src9b = "void t(void)\n{\n    if (ok)\n        n = old_call(a);\n    next();\n}\n"
pos9b = src9b.index("old_call")
end9b = N.close_paren(src9b, pos9b + len(OLD_CALL))
eq(
    "braceless if keeps the call guarded",
    N.rewrite(src9b, pos9b, end9b, [NS_ARGS_A_A, NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    if (ok)\n{\n        Ns.args.a = a;\n        Ns.entry(w);\n"
    "        n = Ns.n;\n        }\n    next();\n}\n",
)

# 14c. the same with the call's value unused: the whole statement is the body
src9c = "void t(void)\n{\n    if (ok)\n        old_call(a);\n    next();\n}\n"
pos9c = src9c.index("old_call")
end9c = N.close_paren(src9c, pos9c + len(OLD_CALL))
eq(
    "braceless if with an unused result stays guarded",
    N.rewrite(src9c, pos9c, end9c, [NS_ARGS_A_A, NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    if (ok)\n{\n        Ns.args.a = a;\n        Ns.entry(w);\n        }\n    next();\n}\n",
)

# 14d. a body that already has its brace does not get a second one
src9d = "void t(void)\n{\n    if (ok)\n    {\n        n = old_call(a);\n    }\n}\n"
pos9d = src9d.index("old_call")
end9d = N.close_paren(src9d, pos9d + len(OLD_CALL))
eq(
    "an already braced body is left alone",
    N.rewrite(src9d, pos9d, end9d, [NS_ARGS_A_A, NS_ENTRY], "Ns.n"),
    "void t(void)\n{\n    if (ok)\n    {\n        Ns.args.a = a;\n        Ns.entry(w);\n        n = Ns.n;\n    }\n}\n",
)

# 14e. A call in the condition of the head is not a body, and the plain statement does not change.
src9e = "void t(void)\n{\n    if (old_call(a))\n    {\n        step();\n    }\n}\n"
pos9e = src9e.index("old_call")
end9e = N.close_paren(src9e, pos9e + len(OLD_CALL))
eq(
    "a condition call is not braced as a body",
    N.rewrite(src9e, pos9e, end9e, [NS_ARGS_A_A, NS_ENTRY], NS_OK),
    "void t(void)\n{\n    Ns.args.a = a;\n    Ns.entry(w);\n    if (Ns.ok)\n    {\n        step();\n    }\n}\n",
)

# 15. the helpers at the edges of the text
M = N.code_mask
eq("an open literal runs to the end", N.split_args('a, "b'), ["a", '"b'])
eq("a trailing comma adds no argument", N.split_args("a, "), ["a"])

s = "x = {1};"
eq("a brace after '=' opens no compound literal", N._brace_is_compound_literal(s, 4, M(s)), False)
s = " a){"
eq("a ')' with no '(' reads as a cast", N._brace_is_compound_literal(s, 3, M(s)), True)
s = "x = ((T)/*)*/){1}"
eq("nested parens and a comment form a cast", N._brace_is_compound_literal(s, s.index("{"), M(s)), True)
s = "#define A \\\n  B\nx"
eq("a continued directive is a directive", N._line_is_directive(s, s.index("\nx")), True)


def start_of(s, word):
    return s[N.statement_start(s, s.index(word)) :]


eq("a statement at the start of the text", start_of("f(old_call(a))", "old_call"), "f(old_call(a))")
eq(
    "a block inside the statement nests",
    start_of("y; x = f({1}) + old_call(a);", "old_call"),
    "x = f({1}) + old_call(a);",
)
eq("a compound literal is not a block", start_of("y; x = (T){1, old_call(a)};", "old_call"), "x = (T){1, old_call(a)};")
eq("a comment with no end of line runs to the end", N.statement_start("a; // tail", 10), 10)
eq("an open block comment runs to the end", N.statement_start("a; /* open", 10), 10)
eq("a block comment before the statement", start_of("a; /* c */ old_call(b);", "old_call"), "old_call(b);")
eq("spaces at the end of the text", N.statement_start("a;   ", 5), 5)

eq("a short circuit with no mask", N.after_short_circuit("f(a) && old(b)", 8), True)
eq("a call at the start is not gated", N.after_short_circuit("old(b)", 0), False)
eq("a macro scan with no mask", N.in_repeating_macro("x + old(b)", 4), False)
eq("a repeating macro", N.in_repeating_macro("DBENCH_OP(l, 4, old(b));", 16), True)

eq("a body head at the start of the text", N.unbraced_body_head("f(a);", 0), False)
eq("only space before the statement", N.unbraced_body_head("  f(a);", 2), False)
eq("a ')' with no '(' is no head", N.unbraced_body_head("a) f(b);", 3), False)
s = "if (x /*)*/) f(b);"
eq("an if head with a comment in it", N.unbraced_body_head(s, s.index("f(b)")), True)
s = "while ((x)) f(b);"
eq("a while head with nested parens", N.unbraced_body_head(s, s.index("f(b)")), True)
eq("a directive line before the statement", N.unbraced_body_head("#if A\nf(b);", 6), False)
eq("a call is no head", N.unbraced_body_head("g(x) f(b);", 5), False)
eq("an else is a head", N.unbraced_body_head("else f(b);", 5), True)

eq("fluff to the end", N._skip_fluff("   ", 0), 3)
eq("a line comment with no end", N._skip_fluff("// x", 0), 4)
eq("a line comment and a directive", N._skip_fluff("// x\n#if A\ny", 0), 11)
eq("a block comment", N._skip_fluff("/* a */y", 0), 7)
eq("an open block comment", N._skip_fluff("/* a", 0), 4)

eq("a do body", N.body_after_head("do f(x); while (0);", 0, 3), 3)
eq("an else if body", N.body_after_head("else if (a) f(x);", 0, 12), 12)
eq("a call in an else if condition", N.body_after_head("else if (g(x)) y;", 0, 9), None)
eq("an else body", N.body_after_head("else /* c */ f(x);", 0, 13), 13)
eq("a braced body", N.body_after_head("if (a) { f(x); }", 0, 9), None)
eq("a call before the body", N.body_after_head("else y;", 0, 2), None)
eq("a head at the end of the text", N.body_after_head("else", 0, 0), None)
eq("no head", N.body_after_head("x = f(a);", 0, 4), None)

eq("a statement end past nested parens and a comment", N.statement_end("f(a;b) /*;*/ c; d", 0), 15)
eq("a statement with no end", N.statement_end("f(a)", 0), 4)

CALL = re.compile(r"\bold\(")
s = 'x = old(1) + old(2) + g("old(3)"); old(4);'
eq("two calls in one statement, and none in a literal", N.calls_in_statement(s, 4, CALL), 2)
s = "x = {old(1), [old(2)]}; old(3);"
eq("a closing brace ends the statement", N.calls_in_statement(s, 5, CALL), 2)
eq("a statement with no end counts to the end", N.calls_in_statement("old(1) + old(2)", 0, CALL), 2)

s = "void t(void)\n{\n    x = old(1) + old(2);\n}\n"
try:
    N.rewrite(s, s.index("old"), s.index(" + "), [NS_ENTRY], NS_OK, pattern=CALL)
    eq("two calls in one statement are refused", "no refusal", "ValueError")
except ValueError as refusal:
    eq("two calls in one statement are refused", "share one statement" in str(refusal), True)

s = "void t(void)\n{\n    if (x) old_call(a);\n}\n"
pos = s.index("old_call")
eq(
    "a body that starts in the middle of a line opens its block there",
    N.rewrite(s, pos, N.close_paren(s, pos + len(OLD_CALL)), [NS_ARGS_A_A, NS_ENTRY], NS_OK, mask=M(s)),
    "void t(void)\n{\n    if (x) {\n    Ns.args.a = a;\n    Ns.entry(w);\n    }\n}\n",
)
s = "void t(void)\n{\n    old_call(a) + 1;\n}\n"
pos = s.index("old_call")
eq(
    "a call that leads its statement and has a value keeps the rest",
    N.rewrite(s, pos, N.close_paren(s, pos + len(OLD_CALL)), [NS_ENTRY], NS_OK),
    "void t(void)\n{\n    Ns.entry(w);\n    Ns.ok + 1;\n}\n",
)

print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
