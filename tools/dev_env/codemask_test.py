"""Self-test for codemask.py: which bytes of a C text are code, and which are a comment or a literal."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from codemask import code_mask, is_code  # noqa: E402

fails = 0


def eq(name, got, want):
    global fails
    if got != want:
        fails += 1
        print("FAIL %s\n  got:  %r\n  want: %r" % (name, got, want))
    else:
        print("ok   %s" % name)


text = 'a = "b"; // c\n'
mask = code_mask(text)
eq("a name is code", is_code(mask, text.index("a")), True)
eq("a literal is not code", is_code(mask, text.index("b")), False)
eq("a comment is not code", is_code(mask, text.index("c")), False)
eq("a position past the end is not code", is_code(mask, len(text) + 5), False)
eq("a block comment ends at its close", list(code_mask("a/*b*/c")), [1, 0, 0, 0, 0, 0, 1])
eq("a block comment with no close runs to the end", list(code_mask("a/*b*")), [1, 0, 0, 0, 0])
eq("an escape in a literal is not code", list(code_mask("'\\''x")), [0, 0, 0, 0, 1])
eq("a literal with no close runs to the end", list(code_mask('"ab')), [0, 0, 0])
eq("an escape at the end of the text is not code", list(code_mask('"a\\')), [0, 0, 0])
eq("a slash alone is code", list(code_mask("a/b/")), [1, 1, 1, 1])

print("\nFAILURES: %d" % fails)
sys.exit(1 if fails else 0)
