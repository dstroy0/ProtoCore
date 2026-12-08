"""Which byte offsets of a C file are code, and which are comment or literal.

A converter that rewrites call sites must not rewrite a call in a /** doc block */ or a // comment.
The text there describes the API, and it does not invoke it. A rewrite there puts statements into
the middle of a comment, and the file breaks with no error.
"""


def code_mask(s):
    """A bytearray parallel to s: 1 where the byte is code, 0 where it is comment or literal text."""
    m = bytearray(b"\x01" * len(s))
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            while i < n and s[i] != "\n":
                m[i] = 0
                i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            m[i] = m[i + 1] = 0
            i += 2
            while i < n and not (s[i] == "*" and i + 1 < n and s[i + 1] == "/"):
                m[i] = 0
                i += 1
            # The loop stops at a "*" only when a "/" follows it. Thus the close holds two bytes.
            if i < n:
                m[i] = m[i + 1] = 0
                i += 2
            continue
        if c in "\"'":
            q = c
            m[i] = 0
            i += 1
            while i < n:
                if s[i] == "\\":
                    m[i] = 0
                    if i + 1 < n:
                        m[i + 1] = 0
                    i += 2
                    continue
                m[i] = 0
                if s[i] == q:
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return m


def is_code(mask, pos):
    return pos < len(mask) and mask[pos] == 1
