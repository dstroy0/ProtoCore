// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rfc1951.c
 * @brief The one definition of the RFC 1951 sec 3.2.5 tables, and the coder over them.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DEFLATE_RFC1951

#include "memoria_operor/memoria_operor.h" // memor.set: build_fixed zeroes its bit-length counts
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h"

EMBED_BEGIN_DECLS

// Length code base values and extra bits (RFC 1951 sec 3.2.5), codes 257..285.
static const short len_base[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                   31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const short len_extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                    2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};

// Distance code base values and extra bits, codes 0..29.
static const short dist_base[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                    33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const short dist_extra[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                     6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// r = the low len bits of code, in the opposite order (a Huffman code goes on the wire MSB-first).
void protocore_rfc1951_reverse_bits(const embed_u8 *work)
{
    (void)work;
    embed_u16 code = Rfc1951V.reverse_bits_args.code;
    int len = Rfc1951V.reverse_bits_args.len;

    embed_u16 r = 0;
    for (int k = 0; k < len; k++)
    {
        r = (embed_u16)((r << 1) | (code & 1));
        code >>= 1;
    }
    Rfc1951V.u16 = r;
}

// The fixed Huffman code/length tables (RFC 1951 sec 3.2.6), each code bit-reversed. ll_code /
// ll_len hold 288 entries, d_code / d_len hold 30.
void protocore_rfc1951_build_fixed(const embed_u8 *work)
{
    embed_u16 *ll_code = Rfc1951V.build_fixed_args.ll_code;
    embed_u8 *ll_len = Rfc1951V.build_fixed_args.ll_len;
    embed_u16 *d_code = Rfc1951V.build_fixed_args.d_code;
    embed_u8 *d_len = Rfc1951V.build_fixed_args.d_len;

    int sym = 0;
    for (; sym < 144; sym++)
    {
        ll_len[sym] = 8;
    }
    for (; sym < 256; sym++)
    {
        ll_len[sym] = 9;
    }
    for (; sym < 280; sym++)
    {
        ll_len[sym] = 7;
    }
    for (; sym < 288; sym++)
    {
        ll_len[sym] = 8;
    }
    for (sym = 0; sym < 30; sym++)
    {
        d_len[sym] = 5;
    }

    // Canonical code assignment (RFC 1951 sec 3.2.2) for the lit/length alphabet.
    embed_u16 bl_count[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = bl_count, .val = 0, .bytes = EMBED_SIZEOF(bl_count));
    for (sym = 0; sym < 288; sym++)
    {
        bl_count[ll_len[sym]]++;
    }
    embed_u16 next_code[16];
    next_code[0] = 0;
    embed_u16 code = 0;
    for (int bits = 1; bits <= 15; bits++)
    {
        code = (embed_u16)((code + bl_count[bits - 1]) << 1);
        next_code[bits] = code;
    }
    for (sym = 0; sym < 288; sym++)
    {
        int len = ll_len[sym];
        Rfc1951V.reverse_bits_args.code = next_code[len];
        Rfc1951V.reverse_bits_args.len = len;
        protocore_rfc1951_reverse_bits(work);
        ll_code[sym] = Rfc1951V.u16;
        next_code[len]++;
    }

    // Distance alphabet: 30 codes all of length 5 -> codes 0..29 in order.
    for (sym = 0; sym < 30; sym++)
    {
        Rfc1951V.reverse_bits_args.code = (embed_u16)sym;
        Rfc1951V.reverse_bits_args.len = 5;
        protocore_rfc1951_reverse_bits(work);
        d_code[sym] = Rfc1951V.u16;
    }
}

// One literal byte through the fixed lit/length code.
void protocore_rfc1951_emit_literal(const embed_u8 *work)
{
    (void)work;
    mmgr_bitor *w = Rfc1951V.emit_literal_args.w;
    const embed_u16 *ll_code = Rfc1951V.emit_literal_args.ll_code;
    const embed_u8 *ll_len = Rfc1951V.emit_literal_args.ll_len;
    embed_u8 b = Rfc1951V.emit_literal_args.b;

    EMBED_CALL(bitio.put, BitorumCfg, .writer = w, .val = ll_code[b], .bit_count = ll_len[b]);
}

// A (len, dist) back-reference through the fixed code tables (RFC 1951 sec 3.2.5).
void protocore_rfc1951_emit_match(const embed_u8 *work)
{
    (void)work;
    mmgr_bitor *w = Rfc1951V.emit_match_args.w;
    const embed_u16 *ll_code = Rfc1951V.emit_match_args.ll_code;
    const embed_u8 *ll_len = Rfc1951V.emit_match_args.ll_len;
    const embed_u16 *d_code = Rfc1951V.emit_match_args.d_code;
    const embed_u8 *d_len = Rfc1951V.emit_match_args.d_len;
    int len = Rfc1951V.emit_match_args.len;
    int dist = Rfc1951V.emit_match_args.dist;

    int li = 0;
    while (li < 28 && len >= len_base[li + 1])
    {
        li++;
    }
    int lsym = 257 + li;
    EMBED_CALL(bitio.put, BitorumCfg, .writer = w, .val = ll_code[lsym], .bit_count = ll_len[lsym]);
    if (len_extra[li])
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = w, .val = (embed_u32)(len - len_base[li]),
                   .bit_count = (embed_u32)len_extra[li]);
    }

    int di = 0;
    while (di < 29 && dist >= dist_base[di + 1])
    {
        di++;
    }
    EMBED_CALL(bitio.put, BitorumCfg, .writer = w, .val = d_code[di], .bit_count = d_len[di]);
    if (dist_extra[di])
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = w, .val = (embed_u32)(dist - dist_base[di]),
                   .bit_count = (embed_u32)dist_extra[di]);
    }
}

/** @brief The operands and the outcome. */
Rfc1951Vars Rfc1951V = {
    .len_base = len_base,
    .len_extra = len_extra,
    .dist_base = dist_base,
    .dist_extra = dist_extra,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DEFLATE_RFC1951
