#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Write the Ed25519 fixed-base comb table: src/crypto/asymmetric/ed25519_comb_table/ed25519_comb_table.h.
#
# ED_COMB[i][j] is (j+1) * 256^i * B in extended coordinates (X, Y, T), with Z equal to 1. The script computes each
# entry in affine coordinates. Before it writes the table, it runs the signed 4-bit comb of ref10 over the table for
# random scalars. It compares each result with a double-and-add over the affine group. The comb is the algorithm of
# the C code. Thus a table that the comb reads wrong fails here, before the C code reads it.
#
#     python -m tools.crypto.gen_ed25519_comb [--check]
#
# --check writes nothing. It exits 1 when the tracked file differs from the output.

import os
import random
import sys

from tools.ci_tooling.check.stamp_version import copyright_line
from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
OUT = os.path.join(ROOT, "src", "crypto", "asymmetric", "ed25519_comb_table", "ed25519_comb_table.h")

P = 2**255 - 19
D = (-121665 * pow(121666, -1, P)) % P
L = 2**252 + 27742317777372353535851937790883648493
VERIFY_COUNT = 300
VERIFY_SEED = 7


def recover_x(y):
    """The even x of the curve point with this y (RFC 8032 sec 5.1.3)."""
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    xx = (u * pow(v, -1, P)) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if x % 2 != 0:
        x = (P - x) % P
    return x


def on_curve(point):
    """True when the affine point satisfies -x^2 + y^2 = 1 + d x^2 y^2."""
    x, y = point
    return (y * y - x * x - 1 - D * x * x * y * y) % P == 0


BASE_Y = (4 * pow(5, -1, P)) % P
BASE = (recover_x(BASE_Y), BASE_Y)


def aff_add(first, second):
    """The sum of two affine points. None is the neutral element."""
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    dd = (D * x1 * x2 * y1 * y2) % P
    x3 = ((x1 * y2 + x2 * y1) * pow((1 + dd) % P, -1, P)) % P
    y3 = ((y1 * y2 + x1 * x2) * pow((1 - dd) % P, -1, P)) % P
    return (x3, y3)


def aff_mul(k, point):
    """k * point by double-and-add over the affine group."""
    total = None
    while k:
        if k & 1:
            total = aff_add(total, point)
        point = aff_add(point, point)
        k >>= 1
    return total


def recode(scalar):
    """The 64 signed 4-bit digits of a 32-octet little-endian scalar (ref10). Each digit is in [-8, 8]."""
    digits = [0] * 64
    for i in range(32):
        digits[2 * i] = scalar[i] & 15
        digits[2 * i + 1] = (scalar[i] >> 4) & 15
    carry = 0
    for i in range(63):
        digits[i] += carry
        carry = (digits[i] + 8) >> 4
        digits[i] -= carry << 4
    digits[63] += carry
    return digits


def build_table():
    """table[i][j] = (j+1) * 256^i * B, in affine coordinates."""
    table = [[None] * 8 for _ in range(32)]
    row_base = BASE
    for i in range(32):
        acc = None
        for j in range(8):
            acc = aff_add(acc, row_base)
            table[i][j] = acc
        for _ in range(8):
            row_base = aff_add(row_base, row_base)
    return table


def comb_lookup(table, digit, row):
    """The signed table entry for one digit: None for 0, and the negated point for a negative digit."""
    if digit == 0:
        return None
    x, y = table[row][abs(digit) - 1]
    return ((-x) % P, y) if digit < 0 else (x, y)


def comb_mul(table, scalar):
    """scalar * B by the comb over table, in the order of the C code: odd digits, four doublings, even digits."""
    digits = recode(scalar)
    total = None
    for i in range(1, 64, 2):
        total = aff_add(total, comb_lookup(table, digits[i], i >> 1))
    for _ in range(4):
        total = aff_add(total, total)
    for i in range(0, 64, 2):
        total = aff_add(total, comb_lookup(table, digits[i], i >> 1))
    return total


def scalars(count, seed):
    """count scalars: below L as r is, clamped as a is, and any 255-bit value."""
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        kind = rng.random()
        if kind < 0.4:
            out.append(rng.randrange(0, L))
        elif kind < 0.8:
            raw = rng.randrange(0, 1 << 256)
            out.append((raw & ~7) & ((1 << 255) - 1) | (1 << 254))
        else:
            out.append(rng.randrange(0, 1 << 255))
    return out


def verify(table, count, seed):
    """Raise AssertionError when the comb over table and the affine product differ for one scalar."""
    for scalar in scalars(count, seed):
        if comb_mul(table, scalar.to_bytes(32, "little")) != aff_mul(scalar, BASE):
            raise AssertionError("comb mismatch s=%x" % scalar)


def words(value):
    """The eight 32-bit little-endian limbs of a field element, as C literals."""
    return ", ".join("0x%08xu" % ((value >> (32 * k)) & 0xFFFFFFFF) for k in range(8))


def render(table):
    """The text of the header."""
    lines = [
        copyright_line(),
        "// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception",
        "//",
        "// GENERATED by tools/crypto/gen_ed25519_comb.py - do not edit by hand.",
        "// Ed25519 fixed-base comb table: ED_COMB[i][j] = (j+1) * 256^i * B, extended (X, Y, T),",
        "// Z implicitly 1. Indexed i in 0..31, j in 0..7. Verified vs an affine reference (RFC 8032 B).",
        "#ifndef PROTOCORE_ED25519_COMB_TABLE_H",
        "#define PROTOCORE_ED25519_COMB_TABLE_H",
        "",
        '#include "protocore_config.h" // the entry point: protocore_types.h for the widths',
        "",
        "#if PROTOCORE_ENABLE_ED25519",
        "",
        "EMBED_BEGIN_DECLS",
        "",
        "static const fe ED_COMB[32][8][3] = {",
    ]
    for row in table:
        lines.append("    {")
        for x, y in row:
            t = (x * y) % P
            lines.extend(["        {{%s}," % words(x), "         {%s}," % words(y), "         {%s}}," % words(t)])
        lines.append("    },")
    lines.extend(
        [
            "};",
            "",
            "EMBED_END_DECLS",
            "",
            "#endif // PROTOCORE_ENABLE_ED25519",
            "",
            "#endif // PROTOCORE_ED25519_COMB_TABLE_H",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv, count=VERIFY_COUNT):
    table = build_table()
    verify(table, count, VERIFY_SEED)
    print("Ed25519 comb verified against the affine product over %d scalars." % count)
    text = render(table)
    name = os.path.relpath(OUT, ROOT).replace("\\", "/")
    if "--check" in argv:
        try:
            with open(OUT, encoding="utf-8", newline="") as fh:
                tracked = fh.read()
        except OSError:
            tracked = None
        if tracked != text:
            print("STALE: %s differs from the output of gen_ed25519_comb" % name, file=sys.stderr)
            return 1
        print("%s: up to date" % name)
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("wrote %s (%d entries)" % (name, 32 * 8))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
