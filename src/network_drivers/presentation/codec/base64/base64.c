// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file base64.c
 * @brief Base64 encoder/decoder implementation.
 *
 * **Encode** is a single portable software codec (RFC 4648) on every target. It only encodes public data
 * here (the SHA-1 in the WebSocket accept). Thus a data-dependent table lookup is fine.
 *
 * **Decode** is one portable **constant-time** codec on every target, for base64 and for base64url. It reads
 * secrets: the Basic-auth credential (RFC 7617), and the JWT and JWS segments (RFC 7515). Thus arithmetic masks map
 * each character to its value, with no branch and no table that the data selects. The time and the use of the cache
 * do not depend on the secret bytes. The padding and the length can select a branch, because they are public.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_BASE64

#include "base64.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded-run walk
#include "protocore_config.h"              // PROTOCORE_BASE64_SWAR (scalar vs SWAR constant-time decode; default SWAR)
#include "verbum_scrutor/verbum_scrutor.h" // the lane math; the classification below is base64's own

EMBED_BEGIN_DECLS

static const char B64_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_base64_encode(const embed_u8 *work);

void protocore_base64_encode(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *src = Base64V.encode_args.src;
    embed_word src_len = Base64V.encode_args.src_len;
    char *dst = Base64V.encode_args.dst;

    embed_word i = 0;
    embed_word j = 0;

    // Full groups: pack 3 input bytes into a 24-bit value, emit as 4 x 6-bit
    // characters (most-significant 6 bits first).
    while (i + 2 < src_len)
    {
        embed_u32 v = ((embed_u32)src[i] << 16) | ((embed_u32)src[i + 1] << 8) | (embed_u32)src[i + 2];
        dst[j++] = B64_TABLE[(v >> 18) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 12) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 6) & 0x3F];
        dst[j++] = B64_TABLE[v & 0x3F];
        i += 3;
    }

    // Tail of 1 or 2 leftover bytes: emit 2 or 3 characters, '='-padded to 4.
    if (i < src_len)
    {
        embed_u32 v = (embed_u32)src[i] << 16;
        if (i + 1 < src_len)
        {
            v |= (embed_u32)src[i + 1] << 8;
        }

        dst[j++] = B64_TABLE[(v >> 18) & 0x3F];
        dst[j++] = B64_TABLE[(v >> 12) & 0x3F];
        dst[j++] = (i + 1 < src_len) ? B64_TABLE[(v >> 6) & 0x3F] : '='; // 3rd char only if 2 input bytes
        dst[j++] = '=';
    }

    dst[j] = '\0';
}

// ---------------------------------------------------------------------------
// Constant-time decode (RFC 4648). The input can be a secret, thus no branch and no table index depends on a
// character. An arithmetic mask covers each range of the alphabet. Thus two inputs of one length take the same time.
// ---------------------------------------------------------------------------

// x, lo, hi are byte values (< 256). Thus a byte-domain subtraction's bit 31 is the borrow flag. Each helper
// returns an all-ones (0xFFFFFFFF) or all-zero mask with no branch and no memory access.
static inline embed_u32 ct_ge(embed_u32 x, embed_u32 lo)
{
    return ((x - lo) >> 31) - 1u; // x >= lo  <=>  no borrow  <=>  bit 31 clear
}
static inline embed_u32 ct_le(embed_u32 x, embed_u32 hi)
{
    return ((hi - x) >> 31) - 1u;
}
static inline embed_u32 ct_eq(embed_u32 x, embed_u32 y)
{
    return ct_ge(x, y) & ct_le(x, y);
}
static inline embed_u32 ct_is_zero(embed_u32 x)
{
    return 0u - ((x - 1u) >> 31); // x==0 -> (0-1)>>31 == 1 -> all-ones; x>=1 -> 0
}

// Map one character to (6-bit value + 1), or 0 if it is not in the alphabet. The +1 bias distinguishes 'A'
// (value 0) from "no match" (0) without a branch. Exactly one range matches. Thus the ORed masked terms
// collapse to that term. `urlsafe` picks the '-' '_' alphabet (RFC 4648 sec 5) over '+' '/'. It is a public
// constant of the call, and a branch on it gives nothing away.
static inline embed_u32 ct_b64_val_plus1(embed_u32 c, int urlsafe)
{
    embed_u32 plus = urlsafe ? (embed_u32)'-' : (embed_u32)'+';
    embed_u32 slash = urlsafe ? (embed_u32)'_' : (embed_u32)'/';
    embed_u32 v = 0;
    v |= ct_ge(c, 'A') & ct_le(c, 'Z') & (c - 'A' + 1u);  // 1..26
    v |= ct_ge(c, 'a') & ct_le(c, 'z') & (c - 'a' + 27u); // 27..52
    v |= ct_ge(c, '0') & ct_le(c, '9') & (c - '0' + 53u); // 53..62
    v |= ct_eq(c, plus) & 63u;                            // value 62 -> +1 = 63
    v |= ct_eq(c, slash) & 64u;                           // value 63 -> +1 = 64
    return v;
}

#if PROTOCORE_BASE64_SWAR
// ---------------------------------------------------------------------------
// SWAR variant: classify 4 characters per 32-bit word instead of one at a time (opt-in, PROTOCORE_BASE64_SWAR).
// The lane math itself is verbum_scrutor; what is base64's own is the classification below.
// Every base64 character is < 0x80. Thus a byte lane never sets its own high bit, and a borrow stays in its lane.
// The masks do not depend on the data, as in the scalar path. docs/FEATURE_PERFORMANCE.md has the measurements.
// ---------------------------------------------------------------------------

// A base64 quad is four characters by definition of the encoding. Thus this path wants at least four
// lanes. The quad is in the low four. Each lane above them holds zero and matches no range, and the cast to 32 bits
// drops it.
EMBED_STATIC_ASSERT(MMGR_SWAR_BYTES >= 4, "base64 SWAR decodes one four-character quad per word");

// The lanes of @p a in [@p lo, @p hi], widened to 0xFF per lane.
static inline embed_word swar_range(embed_word a, embed_u8 lo, embed_u8 hi)
{
    embed_word m = EMBED_CALL(lane.ge, ScrutLaneCfg, .word = a, .byte = lo) &
                   EMBED_CALL(lane.le, ScrutLaneCfg, .word = a, .byte = hi);
    return EMBED_CALL(mask.spread, ScrutMaskCfg, .mask = m);
}

// Decode 4 packed characters (c0 in the low byte) to 4 packed 6-bit values; *ok gets 0xFF in each valid lane.
static inline embed_u32 swar_quad(embed_u32 quad, embed_u32 *ok)
{
    const embed_word a = quad;
    embed_word mAZ = swar_range(a, 'A', 'Z');
    embed_word maz = swar_range(a, 'a', 'z');
    embed_word m09 = swar_range(a, '0', '9');
    embed_word mpl = swar_range(a, '+', '+');
    embed_word msl = swar_range(a, '/', '/');
    embed_word val = (mAZ & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = 'A') + 0u * MMGR_SWAR_ONES)) |
                     (maz & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = 'a') + 26u * MMGR_SWAR_ONES)) |
                     (m09 & (EMBED_CALL(lane.sub7, ScrutLaneCfg, .word = a, .byte = '0') + 52u * MMGR_SWAR_ONES)) |
                     (mpl & (62u * MMGR_SWAR_ONES)) | (msl & (63u * MMGR_SWAR_ONES));
    *ok = (embed_u32)(mAZ | maz | m09 | mpl | msl);
    return (embed_u32)val;
}

// The four 6-bit values of @p quad, one in each octet. A character that is not in the alphabet sets bits of @p bad.
static inline embed_u32 quad_values(embed_u32 quad, embed_u32 *bad)
{
    embed_u32 ok = 0;
    const embed_u32 values = swar_quad(quad, &ok);
    *bad |= ~ok;
    return values;
}
#else
// The four 6-bit values of @p quad, one in each octet. A character that is not in the alphabet sets bits of @p bad.
static inline embed_u32 quad_values(embed_u32 quad, embed_u32 *bad)
{
    embed_u32 values = 0;
    for (embed_u32 shift = 0; shift < 32u; shift += 8u)
    {
        const embed_u32 value_plus1 = ct_b64_val_plus1((quad >> shift) & 0xFFu, 0);
        *bad |= ct_is_zero(value_plus1);
        values |= ((value_plus1 - 1u) & 0x3Fu) << shift;
    }
    return values;
}
#endif // PROTOCORE_BASE64_SWAR

void protocore_base64_decode(const embed_u8 *work)
{
    (void)work;
    const char *const src = Base64V.decode_args.src;
    embed_u8 *const dst = Base64V.decode_args.dst;
    const embed_word dst_cap = Base64V.decode_args.dst_cap;
    Base64V.n = 0;

    // The bound of the length is what dst_cap can hold. Thus a text with no NUL ends there. Canonical base64 is whole
    // quads of 4 characters.
    const embed_word src_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = ((dst_cap + 2) / 3) * 4 + 4);
    if (src_len == 0 || (src_len & 3u) != 0)
    {
        return;
    }

    embed_word out = 0;
    embed_u32 bad = 0; // the OR of all the characters, with one check at the end. Thus the time gives nothing away
    for (embed_word i = 0; i < src_len; i += 4)
    {
        // '=' is legal only as the last one or two characters of the final quad. The position is public, because it is
        // the length. Thus these branches give nothing away.
        const embed_bool is_last = (embed_bool)(i + 4 == src_len);
        const embed_bool pad2 = (embed_bool)(is_last && src[i + 2] == '=');
        const embed_bool pad3 = (embed_bool)(is_last && src[i + 3] == '=');
        const embed_word count = 3u - (pad2 ? 1u : 0u) - (pad3 ? 1u : 0u);
        // "xx=y" has a pad in the third place alone
        if ((pad2 && !pad3) || dst_cap - out < count)
        {
            return;
        }
        // An 'A' (value 0) takes the place of each pad. Thus the four characters classify in one form.
        // Explicit casts take each character as its octet
        const embed_u32 quad = (embed_u32)(embed_u8)src[i] | ((embed_u32)(embed_u8)src[i + 1] << 8) |
                               ((pad2 ? (embed_u32)'A' : (embed_u32)(embed_u8)src[i + 2]) << 16) |
                               ((pad3 ? (embed_u32)'A' : (embed_u32)(embed_u8)src[i + 3]) << 24);
        const embed_u32 values = quad_values(quad, &bad);
        const embed_u32 group = ((values & 0x3Fu) << 18) | (((values >> 8) & 0x3Fu) << 12) |
                                (((values >> 16) & 0x3Fu) << 6) | ((values >> 24) & 0x3Fu);
        for (embed_word k = 0; k < count; k++)
        {
            dst[out + k] = (embed_u8)(group >> (16u - 8u * k)); // Explicit cast keeps one octet of the 24-bit group
        }
        out += count;
    }
    Base64V.n = bad ? 0 : out;
}

// ---------------------------------------------------------------------------
// Base64url (RFC 4648 section 5): '-' / '_' replace '+' / '/', no '=' padding.
// Shared by JWT (HS256) and OIDC (RS256) so the alphabet lives in one place.
// The encoder calls protocore_base64_encode, then changes the two characters in place. The decoder takes the URL
// alphabet alone, and refuses each '='. Thus it needs no second buffer and no pads.
// ---------------------------------------------------------------------------

void protocore_base64_url_encode(const embed_u8 *work)
{
    const embed_u8 *src = Base64V.url_encode_args.src;
    embed_word src_len = Base64V.url_encode_args.src_len;
    char *dst = Base64V.url_encode_args.dst;

    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = src_len;
    Base64V.encode_args.dst = dst;
    protocore_base64_encode(work); // standard base64, '='-padded, NUL-terminated
    embed_word n = 0;
    for (embed_word i = 0; dst[i]; i++)
    {
        char c = dst[i];
        if (c == '=')
        {
            break; // base64url carries no padding
        }
        if (c == '+')
        {
            dst[i] = '-';
        }
        else if (c == '/')
        {
            dst[i] = '_';
        }
        n = i + 1;
    }
    dst[n] = '\0';
    Base64V.n = n;
}

// Constant-time base64url decode (RFC 4648 sec 5, '-'/'_'), used by JWT / JWS (RFC 7515) and OIDC - a
// secret path. Thus it takes the classifier above, and refuses the standard '+' and '/'. RFC 7515 sec 2: a base64url
// text has no '=' at its end. RFC 4648 sec 3.3: the decoder MUST reject a character outside the alphabet, and '=' is
// one. The last group can have 2 or 3 characters. One character has 6 bits and gives no octet, and the text is not
// valid.
void protocore_base64_url_decode(const embed_u8 *work)
{
    (void)work;
    const char *src = Base64V.url_decode_args.src;
    embed_word src_len = Base64V.url_decode_args.src_len;
    embed_u8 *dst = Base64V.url_decode_args.dst;
    embed_word dst_cap = Base64V.url_decode_args.dst_cap;

    embed_word o = 0;
    embed_u32 acc = 0;
    int bits = 0;
    embed_u32 bad = 0; // branchless invalidity accumulator; one check at the end (no per-character leak)
    for (embed_word i = 0; i < src_len; i++)
    {
        embed_u32 ch = (embed_u8)src[i];
        embed_u32 vp = ct_b64_val_plus1(ch, 1);
        bad |= ct_is_zero(vp);
        acc = (acc << 6) | ((vp - 1u) & 0x3Fu);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            if (o >= dst_cap)
            {
                Base64V.n = 0;
                return;
            }
            dst[o++] = (embed_u8)((acc >> bits) & 0xFF);
        }
    }
    if (bad || (src_len & 3u) == 1u)
    {
        Base64V.n = 0;
        return;
    }
    Base64V.n = o;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
Base64Vars Base64V;

EMBED_END_DECLS

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BASE64
