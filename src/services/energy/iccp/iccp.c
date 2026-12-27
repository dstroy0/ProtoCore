// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iccp.c
 * @brief ICCP / TASE.2 data-value codec (see iccp.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ICCP

#include "memoria_operor/memoria_operor.h"
#include "services/energy/iccp/iccp.h"

EMBED_BEGIN_DECLS

// Append a short-form TLV (value length < 128). Returns bytes written at out, or 0 on overflow.
static embed_word tlv(embed_u8 tag, const embed_u8 *val, embed_word val_len, embed_u8 *out, embed_word cap)
{
    if (val_len > 0x7F || 2 + val_len > cap)
    {
        return 0; // internal linkage. Thus its only 7 call sites (all in this
                  // file) pass val_len<=15 (RealQ's line-99 wrap) - never near 0x7F.
    }
    out[0] = tag;
    out[1] = (embed_u8)val_len;
    if (val_len)
    {
        // 1/4-byte field, int_content's >=1 result, or n built from those).
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 2, .src = val, .bytes = val_len);
    }
    return 2 + val_len;
}

// Minimal signed INTEGER content (two's complement, minimal length). Returns length in buf (<= 5).
static embed_word int_content(embed_i32 v, embed_u8 *buf)
{
    // Build big-endian, then trim redundant sign bytes.
    embed_u8 tmp[4];
    tmp[0] = (embed_u8)(v >> 24);
    tmp[1] = (embed_u8)(v >> 16);
    tmp[2] = (embed_u8)(v >> 8);
    tmp[3] = (embed_u8)v;
    embed_word start = 0;
    // Trim leading 0x00 (positive) or 0xFF (negative) while the sign bit is preserved.
    while (start < 3 && ((tmp[start] == 0x00 && (tmp[start + 1] & 0x80) == 0) ||
                         (tmp[start] == 0xFF && (tmp[start + 1] & 0x80) != 0)))
    {
        start++;
    }
    embed_word n = 4 - start;
    for (embed_word i = 0; i < n; i++)
    {
        buf[i] = tmp[start + i];
    }
    return n;
}

embed_word protocore_iccp_state_q(embed_u8 state, embed_u8 flags, const embed_u8 time[4], embed_u8 *out, embed_word cap)
{
    if (!out)
    {
        return 0;
    }
    // Inner: stateAndQuality byte [85], optional time [17].
    embed_u8 inner[16];
    embed_word n = 0;
    embed_u8 sq = (embed_u8)(((state & 0x3) << 6) | (flags & ICCP_QUAL_MASK)); // state in high bits + quality
    embed_word r = tlv(0x85, &sq, 1, inner + n, EMBED_SIZEOF(inner) - n);
    if (!r)
    {
        return 0;
    }
    n += r;
    if (time)
    {
        r = tlv(0x17, time, 4, inner + n, EMBED_SIZEOF(inner) - n);
        if (!r)
        {
            return 0;
        }
        n += r;
    }
    // Wrap as StateQ [A2].
    return tlv(0xA2, inner, n, out, cap);
}

embed_word protocore_iccp_real_q(embed_i32 milli, embed_u8 flags, const embed_u8 time[4], embed_u8 *out, embed_word cap)
{
    if (!out)
    {
        return 0;
    }
    embed_u8 inner[24];
    embed_word n = 0;
    embed_u8 ic[5];
    embed_word il = int_content(milli, ic);
    embed_word r = tlv(0x02, ic, il, inner + n, EMBED_SIZEOF(inner) - n); // INTEGER value
    if (!r)
    {
        return 0;
    }
    n += r;
    embed_u8 q = (embed_u8)(flags & ICCP_QUAL_MASK);
    r = tlv(0x85, &q, 1, inner + n, EMBED_SIZEOF(inner) - n); // quality
    if (!r)
    {
        return 0;
    }
    n += r;
    if (time)
    {
        r = tlv(0x17, time, 4, inner + n, EMBED_SIZEOF(inner) - n);
        if (!r)
        {
            return 0;
        }
        n += r;
    }
    // Wrap as RealQ [A3].
    return tlv(0xA3, inner, n, out, cap);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ICCP
