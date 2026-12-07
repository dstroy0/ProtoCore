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

print("\nFAILURES: %d" % fails)
sys.exit(1 if fails else 0)
