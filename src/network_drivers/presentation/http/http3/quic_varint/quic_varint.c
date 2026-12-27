// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_varint.c
 * @brief QUIC variable-length integer coding - implementation. See quic_varint.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP3

#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_quic_varint_len(const embed_u8 *work, embed_u64 value)
{
    (void)work;

    if (value <= 0x3F)
    {
        return 1;
    }
    if (value <= 0x3FFF)
    {
        return 2;
    }
    if (value <= 0x3FFFFFFF)
    {
        return 4;
    }
    if (value <= QUIC_VARINT_MAX)
    {
        return 8;
    }
    return 0;
}

embed_word protocore_quic_varint_encode(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 value)
{
    embed_word quic_varint_n = QuicVarint.len(work, value);
    embed_word n = quic_varint_n;
    if (n == 0 || cap < n)
    {
        return 0;
    }
    // The 2-bit length prefix (log2 n) sits in the top bits of the first byte.
    static const embed_u8 prefix[9] = {0, 0x00, 0x40, 0, 0x80, 0, 0, 0, 0xC0};
    for (embed_word i = 0; i < n; i++)
    {
        out[n - 1 - i] = (embed_u8)(value >> (8 * i));
    }
    out[0] |= prefix[n];
    return n;
}

embed_bool protocore_quic_varint_decode(const embed_u8 *work, const embed_u8 *in, embed_word len, embed_u64 *value,
                                        embed_word *consumed)
{
    (void)work;

    if (len < 1)
    {
        return EMBED_FALSE;
    }
    embed_word n = (embed_word)1 << (in[0] >> 6); // 1, 2, 4, or 8
    if (len < n)
    {
        return EMBED_FALSE;
    }
    embed_u64 v = (embed_u64)(in[0] & 0x3F);
    for (embed_word i = 1; i < n; i++)
    {
        v = (v << 8) | in[i];
    }
    *value = v;
    *consumed = n;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HTTP3
