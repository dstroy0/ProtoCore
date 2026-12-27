// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hex.c
 * @brief Hex digits, and the conversions both directions. See hex.h.
 *
 * The two digit tables are the module's compile-time storage: one definition and not a copy per
 * translation unit. Nothing else is held - every conversion works in the caller's buffer.
 */

#include "shared/hex/hex.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"

const HexStorage PROTOCORE_HEX = {"0123456789abcdef", "0123456789ABCDEF"};

// A hex character as 0..15, or -1 when it is not a hex digit of either case.
static embed_i8 hex_value(char c)
{
    if (c >= '0' && c <= '9')
    {
        return (embed_i8)(c - '0');
    }
    if (c >= 'a' && c <= 'f')
    {
        return (embed_i8)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F')
    {
        return (embed_i8)(c - 'A' + 10);
    }
    return -1;
}

void protocore_hex_digit(const embed_u8 *work)
{
    (void)work;
    const char *digits = HexV.args.upper ? PROTOCORE_HEX.upper : PROTOCORE_HEX.lower;
    HexV.ch = digits[HexV.args.nibble & 0x0Fu];
}

void protocore_hex_val(const embed_u8 *work)
{
    (void)work;
    HexV.i8 = hex_value(HexV.args.ch);
}

void protocore_hex_u32(const embed_u8 *work)
{
    (void)work;
    embed_u32 v = HexV.args.v;
    char *out = HexV.io.out;

    // The width is counted before any digit is written so each digit lands at its final index,
    // which is why no reversal buffer is needed.
    embed_u8 digits = 1;
    for (embed_u32 probe = v; probe >= 16u; probe >>= 4)
    {
        digits++;
    }
    for (embed_u8 i = digits; i > 0; i--)
    {
        out[i - 1] = PROTOCORE_HEX.lower[v & 0x0Fu];
        v >>= 4;
    }
    HexV.u8 = digits;
}

void protocore_hex_encode(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *in = HexV.io.in;
    const embed_u32 n = HexV.io.n;
    char *out = HexV.io.out;
    const char *digits = HexV.args.upper ? PROTOCORE_HEX.upper : PROTOCORE_HEX.lower;

    for (embed_u32 i = 0; i < n; i++)
    {
        out[2 * i] = digits[(in[i] >> 4) & 0x0Fu];
        out[2 * i + 1] = digits[in[i] & 0x0Fu];
    }
    out[2 * n] = '\0';
}

void protocore_hex_decode(const embed_u8 *work)
{
    (void)work;
    const char *in = HexV.io.text;
    const embed_u32 hexlen = HexV.io.n;
    embed_u8 *out = HexV.io.bytes;
    const embed_u32 out_cap = HexV.io.cap;

    HexV.i32 = -1;
    if ((hexlen % 2) != 0 || (hexlen / 2) > out_cap)
    {
        return;
    }
    for (embed_u32 i = 0; i < hexlen; i += 2)
    {
        embed_i8 hi = hex_value(in[i]);
        embed_i8 lo = hex_value(in[i + 1]);
        if (hi < 0 || lo < 0)
        {
            return; // a bad digit stops the run where it is found
        }
        out[i / 2] = (embed_u8)((hi << 4) | lo);
    }
    HexV.i32 = (embed_i32)(hexlen / 2);
}

// Copy the @p run characters at @p from to offset @p at of HexV.io.out. False when they and a NUL do not fit.
static embed_bool uri_copy(embed_u32 at, const char *from, embed_u32 run)
{
    if (run >= HexV.io.cap - at)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = HexV.io.out + at, .src = from, .bytes = run);
    return EMBED_TRUE;
}

void protocore_hex_uri_decode(const embed_u8 *work)
{
    (void)work;
    const char *const in = HexV.io.text;
    const embed_u32 n = HexV.io.n;
    embed_u32 at = 0u;
    embed_u32 len = 0u;

    HexV.i32 = -1;
    if (HexV.io.cap == 0u)
    {
        return;
    }
    while (at < n)
    {
        const char *const escape =
            EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = in + at, .cap = n - at, .byte = (embed_u8)'%');
        // Explicit cast narrows the distance, which n bounds
        const embed_u32 run = escape != EMBED_NULL ? (embed_u32)(escape - (in + at)) : n - at;
        if (!uri_copy(len, in + at, run))
        {
            return;
        }
        at += run;
        len += run;
        if (at < n)
        {
            const embed_i8 hi = n - at > 2u ? hex_value(in[at + 1u]) : (embed_i8)-1;
            const embed_i8 lo = hi >= 0 ? hex_value(in[at + 2u]) : (embed_i8)-1;
            // Explicit cast keeps the octet of the two digits
            const char octet = lo >= 0 ? (char)((hi << 4) | lo) : '\0';
            if (octet == '\0' || !uri_copy(len, &octet, 1u))
            {
                return;
            }
            at += 3u;
            len++;
        }
    }
    HexV.io.out[len] = '\0';
    HexV.i32 = (embed_i32)len; // Explicit cast gives the length, which the buffer bounds
}

// The characters that a path has with no escape: the unreserved ones of RFC 3986 sec 2.3, and the '/'.
static const char URI_PLAIN[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/";

void protocore_hex_uri_encode(const embed_u8 *work)
{
    (void)work;
    const char *const in = HexV.io.text;
    const embed_u32 n = HexV.io.n;
    embed_u32 at = 0u;
    embed_u32 len = 0u;

    HexV.i32 = -1;
    if (HexV.io.cap == 0u)
    {
        return;
    }
    while (at < n)
    {
        // Explicit cast narrows the run, which n bounds
        const embed_u32 run =
            (embed_u32)EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = in + at, .cap = n - at, .other = URI_PLAIN);
        if (!uri_copy(len, in + at, run))
        {
            return;
        }
        at += run;
        len += run;
        if (at < n)
        {
            const embed_u8 octet = (embed_u8)in[at]; // Explicit cast reads the character as an octet
            // The three characters of the escape and a NUL must fit.
            if (HexV.io.cap - len <= 3u)
            {
                return;
            }
            HexV.io.out[len] = '%';
            HexV.io.out[len + 1u] = PROTOCORE_HEX.upper[octet >> 4];
            HexV.io.out[len + 2u] = PROTOCORE_HEX.upper[octet & 0x0Fu];
            at++;
            len += 3u;
        }
    }
    HexV.io.out[len] = '\0';
    HexV.i32 = (embed_i32)len; // Explicit cast gives the length, which the buffer bounds
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
HexVars HexV;
