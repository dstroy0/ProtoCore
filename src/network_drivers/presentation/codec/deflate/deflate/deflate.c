// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file deflate.c
 * @brief Bounded RFC 1951 DEFLATE compressor - implementation.
 *
 * Fixed-Huffman (BTYPE=01) encoding with greedy LZ77 matching over a bounded
 * window. Hash chains (head[]/prev[]) locate candidate matches; the chain depth
 * and the window are both capped so the per-byte cost is bounded - deterministic
 * and not maximal compression, which suits the small messages this serves.
 * The static code tables are generated from the RFC 1951 sec 3.2.6 code lengths
 * (the same lengths inflate's fixed() builds) so the two stay in lock-step.
 *
 * Bits are packed LSB-first into the byte stream; Huffman codes are stored
 * bit-reversed so writing them LSB-first puts them on the wire MSB-first as
 * RFC 1951 sec 3.1.1 requires. All state is the caller's scratch plus the stack.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_WS_DEFLATE

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/deflate/deflate/deflate.h"

#include "bitorum_introitus_exitus/bitorum_introitus_exitus.h"
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h" // RFC1951: the sec 3.2.5 tables

#define PROTOCORE_MIN_MATCH 3   // shortest LZ77 back-reference
#define PROTOCORE_MAX_MATCH 258 // longest (RFC 1951 length code 285)
#define PROTOCORE_HASH_BITS 10  // hash table size = 1<<PROTOCORE_HASH_BITS buckets
#define PROTOCORE_HASH_SIZE (1 << PROTOCORE_HASH_BITS)
#define PROTOCORE_HASH_MASK (PROTOCORE_HASH_SIZE - 1)
#define PROTOCORE_WINDOW 512 // max back-reference distance (>= WS_FRAME_SIZE)
#define PROTOCORE_WIN_MASK (PROTOCORE_WINDOW - 1)
#define PROTOCORE_MAX_CHAIN 64 // bounded hash-chain walk per position
#define PROTOCORE_NONE 0xFFFF  // empty hash entry / chain terminator

// All working memory protocore_deflate_raw() needs, laid over the caller's scratch.
typedef struct
{
    embed_u16 head[PROTOCORE_HASH_SIZE]; // most-recent position for each 3-byte hash
    embed_u16 prev[PROTOCORE_WINDOW];    // previous position with the same hash (chain)
    embed_u16 ll_code[288];              // fixed lit/length Huffman codes (bit-reversed)
    embed_u8 ll_len[288];                // their lengths in bits
    embed_u16 d_code[30];                // fixed distance Huffman codes (bit-reversed)
    embed_u8 d_len[30];                  // their lengths in bits (all 5)
} Tables;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Tables) <= DEFLATE_SCRATCH_SIZE, "bump DEFLATE_SCRATCH_SIZE");

// 3-byte rolling hash into a PROTOCORE_HASH_SIZE bucket.
static inline int hash3(const embed_u8 *p)
{
    return (int)(((embed_u32)p[0] << 8 ^ (embed_u32)p[1] << 4 ^ (embed_u32)p[2]) & PROTOCORE_HASH_MASK);
}

// Walks the hash chain of position i, and gives the longest earlier match inside the window (RFC 1951 sec 4). The chain
// is newest-first. Thus the walk stops at the first candidate outside the window, and on a match as long as the
// lookahead allows. best_len stays 0 when no candidate matches.
static void longest_match(const Tables *t, const embed_u8 *src, embed_word src_len, embed_word i, int *best_len,
                          int *best_dist)
{
    embed_u16 cand = t->head[hash3(src + i)];
    int chain = PROTOCORE_MAX_CHAIN;
    embed_word max_len = src_len - i;
    if (max_len > (embed_word)PROTOCORE_MAX_MATCH)
    {
        max_len = PROTOCORE_MAX_MATCH;
    }
    while (cand != PROTOCORE_NONE && chain > 0 && i - cand <= (embed_word)PROTOCORE_WINDOW)
    {
        chain--; // bound the hash-chain walk; decrement here, not in the && (no side effect in the condition)
        embed_word l = 0;
        while (l < max_len && src[cand + l] == src[i + l])
        {
            l++;
        }
        if ((int)l > *best_len)
        {
            *best_len = (int)l;
            *best_dist = (int)(i - cand);
        }
        if (l >= max_len)
        {
            break; // nothing beats the lookahead limit
        }
        cand = t->prev[cand & PROTOCORE_WIN_MASK];
    }
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

DeflateResult protocore_deflate_raw(const embed_u8 *work, const embed_u8 *src, embed_word src_len, embed_u8 *dst,
                                    embed_word dst_cap, embed_word *out_len, void *scratch, embed_word scratch_len)
{
    if (scratch_len < DEFLATE_SCRATCH_SIZE)
    {
        return DEFLATE_ERR_SCRATCH;
    }

    Tables *t = (Tables *)scratch;
    Rfc1951V.build_fixed_args.ll_code = t->ll_code;
    Rfc1951V.build_fixed_args.ll_len = t->ll_len;
    Rfc1951V.build_fixed_args.d_code = t->d_code;
    Rfc1951V.build_fixed_args.d_len = t->d_len;
    Rfc1951.build_fixed(work);
    for (int i = 0; i < PROTOCORE_HASH_SIZE; i++)
    {
        t->head[i] = PROTOCORE_NONE;
    }

    mmgr_bitor w = EMBED_CALL(bitio.init, BitorumCfg, .out = dst, .cap = dst_cap);

    // One fixed-Huffman block, not final (permessage-deflate streams never set
    // BFINAL): BFINAL=0 (1 bit), BTYPE=01 (2 bits, value 1).
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 1);
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 1, .bit_count = 2);

    embed_word i = 0;
    while (i < src_len)
    {
        int best_len = 0;
        int best_dist = 0;

        // Only positions with PROTOCORE_MIN_MATCH lookahead bytes can start a match.
        if (i + PROTOCORE_MIN_MATCH <= src_len)
        {
            longest_match(t, src, src_len, i, &best_len, &best_dist);
        }

        embed_word advance;
        if (best_len >= PROTOCORE_MIN_MATCH)
        {
            Rfc1951V.emit_match_args.w = &w;
            Rfc1951V.emit_match_args.ll_code = t->ll_code;
            Rfc1951V.emit_match_args.ll_len = t->ll_len;
            Rfc1951V.emit_match_args.d_code = t->d_code;
            Rfc1951V.emit_match_args.d_len = t->d_len;
            Rfc1951V.emit_match_args.len = best_len;
            Rfc1951V.emit_match_args.dist = best_dist;
            Rfc1951.emit_match(work);
            advance = (embed_word)best_len;
        }
        else
        {
            Rfc1951V.emit_literal_args.w = &w;
            Rfc1951V.emit_literal_args.ll_code = t->ll_code;
            Rfc1951V.emit_literal_args.ll_len = t->ll_len;
            Rfc1951V.emit_literal_args.b = src[i];
            Rfc1951.emit_literal(work);
            advance = 1;
        }

        // Step over the consumed bytes, inserting each into the hash chains so
        // later positions can reference them (only where PROTOCORE_MIN_MATCH bytes remain).
        // The byte comparison above always validates a candidate before use. Thus a
        // stale insert can only cost ratio, never correctness.
        embed_word end = i + advance;
        while (i < end)
        {
            if (i + PROTOCORE_MIN_MATCH <= src_len)
            {
                int h = hash3(src + i);
                t->prev[i & PROTOCORE_WIN_MASK] = t->head[h];
                t->head[h] = (embed_u16)i;
            }
            i++;
        }
    }

    // End-of-block, then a sync flush: byte-align via an empty stored block and
    // drop its 0x00 0x00 0xff 0xff tail (RFC 7692 sec 7.2.1), leaving a ready
    // permessage-deflate payload.
    // end-of-block symbol
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = t->ll_code[256], .bit_count = t->ll_len[256]);
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 1); // BFINAL=0 (empty stored block)
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 2); // BTYPE=00 (stored)
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);
    static const embed_u8 marker[4] = {0x00, 0x00, 0xff, 0xff};
    for (int k = 0; k < 4; k++)
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = marker[k], .bit_count = 8);
    }

    if (w.overflow)
    {
        return DEFLATE_ERR_OVERFLOW;
    }
    *out_len = w.bytes_written - 4; // strip the marker for the on-wire payload
    return DEFLATE_OK;
}

#endif // PROTOCORE_ENABLE_WS_DEFLATE
