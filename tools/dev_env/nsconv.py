"""Shared call-rewrite primitives. They handle three cases correctly:

1. String and character literals. A '(' or ',' inside "a\"b" or ')' is not syntax. Thus every scan
   here steps over literals, and does not count their characters.
2. The place of the staging. A converted call becomes several assignments, plus an entry call.
   Those are statements. Thus they belong above the whole outer STATEMENT. They must never go
   at the start of the line of the call. Inside a multi-line macro argument list, that place is
   between the arguments of the macro, and does not compile.
3. Loop conditions. `while ((n = f(x)) > 0)` evaluates the call again on every iteration. A move
   of the call above the loop calls it one time, and the loop spins forever. The tool cannot
   rewrite that correctly. Thus it refuses and reports, and does not guess.
"""

import re

from codemask import code_mask


def _skip_literal(s, i):
    """i indexes the opening quote; returns the index just past the closing one."""
    q = s[i]
    i += 1
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == q:
            return i + 1
        i += 1
    return i


def close_paren(s, open_after):
    """open_after indexes just past a '('; returns the index just past its matching ')'."""
    i, depth = open_after, 1
    while i < len(s) and depth:
        c = s[i]
        if c in "\"'":
            i = _skip_literal(s, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    return i


def split_args(txt):
    """Top-level comma split, literal-aware."""
    out, depth, cur, i = [], 0, [], 0
    while i < len(txt):
        c = txt[i]
        if c in "\"'":
            j = _skip_literal(txt, i)
            cur.append(txt[i:j])
            i = j
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def has_statement_separator(txt):
    """True when txt holds a ';' that is real syntax and not text inside a literal.

    An HTML entity in a string ("a&lt;b") carries a ';' that is not a statement separator. Thus this steps over
    literals, and does not search the raw text.
    """
    i = 0
    while i < len(txt):
        c = txt[i]
        if c in "\"'":
            i = _skip_literal(txt, i)
            continue
        if c == ";":
            return True
        i += 1
    return False


def _prev_significant(s, i):
    """Walk back from i over whitespace and literals; returns the index of the previous char."""
    while i > 0 and s[i - 1] in " \t\r\n":
        i -= 1
    return i


def _brace_is_compound_literal(s, brace, mask):
    """True when s[brace] == '{' opens a compound literal and not a block.

    `(T[]){...}`, `if (x) {` and `void f(void) {` all put a ')' before the brace. Thus the ')' decides nothing.

    The character just before the '(' that ')' closes separates them. An identifier character means a call, a definition
    or a control statement. Thus the brace opens a block. Each other character (a comma, an '=', an open paren, the
    start of a statement) means that the parens were a cast. Thus the brace opens an initializer.
    """
    j = brace - 1
    while j > 0 and (not mask[j] or s[j] in " \t\r\n"):
        j -= 1
    if j <= 0 or s[j] != ")":
        return False
    depth = 0
    while j > 0:
        if mask[j]:
            if s[j] == ")":
                depth += 1
            elif s[j] == "(":
                depth -= 1
                if depth == 0:
                    break
        j -= 1
    k = j - 1
    while k > 0 and (not mask[k] or s[k] in " \t\r\n"):
        k -= 1
    return not (k >= 0 and (s[k].isalnum() or s[k] == "_"))


def _line_is_directive(s, nl):
    """True when the line ending at the newline `nl` is a preprocessor directive.

    A directive that continues with a backslash at the end carries the whole run. Thus the code tests the first line of
    the run.
    """
    while True:
        b = s.rfind("\n", 0, nl) + 1
        line = s[b:nl].rstrip("\r")
        if b == 0 or s[b - 2 : b - 1] != "\\":
            return line.lstrip().startswith("#")
        nl = b - 1


def statement_start(s, pos, mask=None):
    """Index of the first non-space character of the statement that contains pos.

    Walks back to the nearest ';', '{', '}', ':' or preprocessor directive line at nest depth zero. It steps over each
    '(' or '[' that opened before pos. That is a call or macro argument list around the position, and the statement
    started before it. Comment and literal bytes are text, and not syntax. An apostrophe in "Setter's" is not a char
    literal, and parens in prose do not nest. Thus the walk skips both.
    """
    if mask is None:
        mask = code_mask(s)
    i, depth = pos, 0
    while i > 0:
        if not mask[i - 1]:
            i -= 1
            continue
        c = s[i - 1]
        if c == "\n" and depth == 0 and _line_is_directive(s, i - 1):
            break  # a `#if` / `#endif` bounds the arm: a statement does not start on its far side
        if c in ")]":
            depth += 1
        elif c in "([":
            if depth == 0:
                i -= 1  # an argument list we are inside: the statement started before it
                continue
            depth -= 1
        elif c == "}":
            if depth == 0:
                break  # a complete block precedes us: it ended the previous statement
            depth += 1
        elif c == "{":
            # `(T[]){ ... }` is a compound literal, and not a block. A stop at its brace puts the staging inside the
            # initializer. `if (x) {` looks the same until you read past the '('.
            if depth:
                depth -= 1
            elif _brace_is_compound_literal(s, i - 1, mask):
                i -= 1
                continue
            else:
                break
        elif depth == 0 and c in ";:":
            break
        i -= 1
    # Forward to the own first character of the statement. A comment between the separator and the statement is text.
    # Thus the walk steps over it. A stop on it puts the statement start on the PREVIOUS line. The staging then goes
    # above the statement before this one.
    while i < len(s):
        if s[i] in " \t\r\n":
            i += 1
        elif s[i : i + 2] == "//":
            i = s.find("\n", i)
            if i == -1:
                return len(s)
        elif s[i : i + 2] == "/*":
            j = s.find("*/", i + 2)
            i = len(s) if j == -1 else j + 2
        else:
            break
    return i


LOOP = re.compile(r"\b(while|for)\s*\($")


def after_short_circuit(s, pos, mask=None):
    """True when the call at pos sits to the right of an `&&`, `||`, `?` or `:` in the same statement.

    A move of the call above the statement runs it before the operand that gates it, and always. `if (!r8(REG, &irq) ||
    !data_ready(irq))` is the shape: r8 fills irq, and the right operand reads it. Thus a moved data_ready sees the
    value from before the read. It also runs when r8 already decided the answer.

    A conditional operator gates its branches in the same way, and a miss is worse. The staging for the second branch
    moves INTO the middle of the expression, and not above it. Then `return algo == CMAC ? verify_cmac(...) :
    verify(...)` is a syntax error. The half of it that parses runs verify_cmac always.
    """
    if mask is None:
        mask = code_mask(s)
    depth = 0
    i = pos - 1
    while i >= 0:
        if not mask[i]:
            i -= 1
            continue
        c = s[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                break  # out to the enclosing call or condition: no operator gated us
            depth -= 1
        elif depth == 0 and c in "&|" and i > 0 and s[i - 1] == c:
            return True
        elif depth == 0 and c == "?":
            return True
        # `:` also ends a label, a bitfield width and a `case`. Only the one of a `?` that the scan already passed on
        # this statement gates a branch.
        elif depth == 0 and c == ":" and s[i - 1 : i] != ":" and s[i + 1 : i + 2] != ":":
            return "?" in _statement_before(s, i, mask)
        elif depth == 0 and c == ";":
            break
        i -= 1
    return False


def _statement_before(s, pos, mask):
    """The code bytes from the start of this statement up to @p pos, comments and literals blanked."""
    i, out = pos - 1, []
    while i >= 0 and mask[i] and s[i] != ";" and s[i] != "{" and s[i] != "}":
        out.append(s[i])
        i -= 1
    return "".join(reversed(out))


# Macros that evaluate an argument more than one time. A move of a call out of one of these is the loop-condition error
# inside a macro. DBENCH_OP(label, n, expr) runs expr n times, to time it. Thus a call moved above it runs one time, and
# the benchmark then times an addition. DBENCH_BULK gives its expr to the same DBENCH_CYCLES loop. Thus a miss of
# DBENCH_BULK gives a bench that times `sink += Ns.n`.
REPEATING = ("DBENCH_OP", "DBENCH_BULK", "DBENCH_CYCLES")


def last_word(text):
    """The word at the very end of text, or "" when text does not end in a word character."""
    n = len(text)
    while n > 0 and (text[n - 1].isalnum() or text[n - 1] == "_"):
        n -= 1
    return text[n:]


def in_repeating_macro(s, pos, mask=None):
    """True when the call at pos is inside an argument of a macro that re-evaluates it."""
    if mask is None:
        mask = code_mask(s)
    i, depth = pos, 0
    while i > 0:
        if not mask[i - 1]:
            i -= 1
            continue
        c = s[i - 1]
        if c in ")]":
            depth += 1
        elif c in "([":
            if depth == 0:
                head = last_word(s[: i - 1].rstrip())
                if c == "(" and head in REPEATING:
                    return True
            else:
                depth -= 1
        elif depth == 0 and c in ";{}":
            break
        i -= 1
    return False


def in_loop_condition(s, pos, mask=None):
    """True when the call at pos is inside the control expression of a while/for."""
    st = statement_start(s, pos, mask)
    head = s[st:pos]
    if re.match(r"\s*(while|for)\s*\(", head):
        return True
    # `do { ... } while (f(x));` - the statement starts at the 'while'
    return bool(re.match(r"\s*while\s*\(", head))


def unbraced_body_head(s, st, mask=None):
    """True when the statement at `st` is the whole unbraced body of a control head.

    `if (x) f(a);`, an `else` with no brace, a one-line `for` or `while`: the body is one statement. A rewrite turns
    that statement into several. Only the first stays in the body, and the rest run always. That code compiles, and the
    arm that must not run overwrites the result of the other branch.

    Reads backwards from `st` over space, comments and directive lines. A head with no brace after
    it is a `)` that closes an `if` / `for` / `while` head, or the keyword `else` or `do`.
    """
    if mask is None:
        mask = code_mask(s)
    i = st
    while i > 0:
        if not mask[i - 1]:
            i -= 1
            continue
        c = s[i - 1]
        if c == "\n" and _line_is_directive(s, i - 1):
            i = line_start(s, i - 1)
            continue
        if c in " \t\r\n":
            i -= 1
            continue
        break
    if i == 0:
        return False
    if s[i - 1] == ")":
        open_paren = _open_paren(s, i - 1, mask)
        if open_paren < 0:
            return False
        return last_word(s[:open_paren].rstrip()) in ("if", "for", "while")
    return last_word(s[:i]) in ("else", "do")


_HEAD = re.compile(r"(?:if|for|while|switch)\s*\(")


def _skip_fluff(s, i):
    """Forward over space, comments and whole directive lines."""
    while i < len(s):
        if s[i] in " \t\r\n":
            i += 1
        elif s[i : i + 2] == "//" or (s[i] == "#" and s[line_start(s, i) : i].strip() == ""):
            j = s.find("\n", i)
            i = len(s) if j == -1 else j
        elif s[i : i + 2] == "/*":
            j = s.find("*/", i + 2)
            i = len(s) if j == -1 else j + 2
        else:
            break
    return i


def body_after_head(s, st, call_start):
    """When the statement at `st` is a control head, where its unbraced body starts.

    `if (x) n = f(a);` is ONE statement to statement_start. Thus a move of the staging above it runs the call for each
    value of the condition. That is the same defect that `after_short_circuit` refuses for `&&`. Returns None when `st`
    is not a head, or the call is in the own condition of the head. It also returns None when the body already has a
    brace.
    """
    m = _HEAD.match(s, st)
    if m:
        close = close_paren(s, m.end())
        if call_start < close:
            return None  # the call is the condition, not the body
        i = close
    else:
        m2 = re.match(r"(?:else|do)\b", s[st:])
        if not m2:
            return None
        i = st + m2.end()
        if s[st : st + 4] == "else":
            j = _skip_fluff(s, i)
            m3 = _HEAD.match(s, j)
            if m3:
                close = close_paren(s, m3.end())
                if call_start < close:
                    return None
                i = close
    i = _skip_fluff(s, i)
    if i >= len(s) or s[i] == "{" or i > call_start:
        return None
    return i


def statement_end(s, pos, mask=None):
    """Index just after the `;` that ends the statement that contains pos."""
    if mask is None:
        mask = code_mask(s)
    depth, i = 0, pos
    while i < len(s):
        if mask[i]:
            c = s[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == ";" and depth <= 0:
                return i + 1
        i += 1
    return len(s)


def _open_paren(s, close, mask):
    """Index of the `(` matching the `)` at `close`, or -1."""
    depth, i = 0, close
    while i >= 0:
        if mask[i]:
            if s[i] == ")":
                depth += 1
            elif s[i] == "(":
                depth -= 1
                if depth == 0:
                    return i
        i -= 1
    return -1


def line_start(s, pos):
    return s.rfind("\n", 0, pos) + 1


def indent_of(s, pos):
    return re.match(r"[ \t]*", s[line_start(s, pos) :]).group(0)


def calls_in_statement(s, pos, pattern, mask=None):
    """The count of calls that match `pattern` in the statement that contains pos."""
    if mask is None:
        mask = code_mask(s)
    st = statement_start(s, pos, mask)
    end = pos
    depth = 0
    while end < len(s):
        if not mask[end]:
            end += 1
            continue
        c = s[end]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == ";" and depth == 0:
            break
        end += 1
    # Count only matches that are code. A bench label such as "protocore_config_get_str (trunc)" names the entry inside
    # a string literal. That is text, and not a second call.
    return sum(1 for m in pattern.finditer(s, st, end + 1) if mask[m.start()])


def rewrite(s, call_start, call_end, staging, value, pattern=None, mask=None):
    """Replace s[call_start:call_end] with `value`, and move `staging` above the statement.

    When the call was the whole statement (its value unused) the statement and its ';' go away and
    only the staging remains. Raises when the call is a loop condition: see the module docstring.
    """
    if mask is None:
        mask = code_mask(s)
    if in_loop_condition(s, call_start, mask):
        raise ValueError("call is a loop condition; rewrite it by hand")
    if in_repeating_macro(s, call_start, mask):
        raise ValueError("call is inside a macro that re-evaluates it; rewrite it by hand as (Entry(w), read)")
    if after_short_circuit(s, call_start, mask):
        raise ValueError(
            "call is the right operand of && or ||; hoisting runs it before the operand "
            "that gates it, and unconditionally. Rewrite it by hand"
        )
    # The code cannot move two calls to the same namespace in one statement, because the namespace has one result
    # member. The second value then overwrites the first, and both reads see the last. The call memcmp(f(0)->h, f(1)->h,
    # n) then compares a value with itself, with no error.
    if pattern is not None and calls_in_statement(s, call_start, pattern, mask) > 1:
        raise ValueError(
            "two calls to this namespace share one statement; capture the first result "
            "into a local and rewrite by hand"
        )
    st = statement_start(s, call_start, mask)
    # One statement becomes several. Thus a control head with no brace must get one. Without it, the call runs for each
    # value of the condition, and only the first staging line stays in the body.
    brace = unbraced_body_head(s, st, mask)
    if not brace:
        inner = body_after_head(s, st, call_start)
        if inner is not None:
            st, brace = inner, True
    ls = line_start(s, st)
    if s[ls:st].strip() != "":
        ls = st  # the body starts mid-line (`if (x) f(a);`): open the block where it starts
    indent = re.match(r"[ \t]*", s[line_start(s, st) :]).group(0)
    body = "\n".join(indent + line for line in staging)
    open_b, close_b = ("{\n", "\n" + indent + "}") if brace else ("", "")
    lead = s[ls:call_start]  # the statement's own text before the call, indentation included
    if lead.strip() == "":
        j = call_end
        while j < len(s) and s[j] in " \t":
            j += 1
        if s[j : j + 1] == ";":
            return s[:ls] + open_b + body + close_b + s[j + 1 :]
    if not brace:
        return s[:ls] + body + "\n" + lead + value + s[call_end:]
    # The `;` still sits past the call. Thus the closing brace goes after the whole statement.
    end = statement_end(s, call_end, mask)
    return s[:ls] + open_b + body + "\n" + lead + value + s[call_end:end] + close_b + s[end:]
