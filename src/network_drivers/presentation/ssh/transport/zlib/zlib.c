// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file zlib.c
 * @brief RFC 1951 deflate: fixed-Huffman blocks and the SSH partial flush.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_ZLIB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/zlib/zlib.h"

#include "bitorum_introitus_exitus/bitorum_introitus_exitus.h"
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h" // the sec 3.2.5 tables

#define PROTOCORE_MIN_MATCH 3   // shortest LZ77 back-reference
#define PROTOCORE_MAX_MATCH 258 // longest (RFC 1951 length code 285)
#define PROTOCORE_HASH_MASK (SSH_ZLIB_HASH_SIZE - 1)
#define PROTOCORE_WINDOW PROTOCORE_SSH_ZLIB_WINDOW // max back-reference distance (power of two)
#define PROTOCORE_MAX_CHAIN 128                    // bounded hash-chain walk per position
#define PROTOCORE_NONE 0xFFFF                      // empty hash entry / chain terminator

// The hash of 3 bytes, into a SSH_ZLIB_HASH_SIZE bucket.
static inline int hash3(const embed_u8 *p)
{
    return (int)(((embed_u32)p[0] << 10 ^ (embed_u32)p[1] << 5 ^ (embed_u32)p[2]) & PROTOCORE_HASH_MASK);
}

// Walk the hash chain from cand (newest-first) for the longest match of buf[i..] within PROTOCORE_WINDOW.
// Writes the best match length/distance found (both 0 if none).
static void zlib_chain_match(const SshDeflate *z, const embed_u8 *buf, embed_word i, embed_u16 cand, int chain,
                             embed_word max_len, int *best_len, int *best_dist)
{
    *best_len = 0;
    *best_dist = 0;
    // The chain is newest-first. Thus the walk stops at the first candidate past the window, and at a match of max_len.
    while (cand != PROTOCORE_NONE && chain > 0 && i - cand <= (embed_word)PROTOCORE_WINDOW &&
           (embed_word)*best_len < max_len)
    {
        chain--;
        const embed_word dist = i - cand;
        embed_word l = 0;
        while (l < max_len && buf[cand + l] == buf[i + l])
        {
            l++;
        }
        if ((int)l > *best_len)
        {
            *best_len = (int)l;
            *best_dist = (int)dist;
        }
        cand = z->prev[cand];
    }
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_zlib_init(const embed_u8 *work, SshDeflate *z, embed_u8 *win, embed_u16 *head, embed_u16 *prev,
                         embed_u16 *ll_code, embed_u8 *ll_len, embed_u16 *d_code, embed_u8 *d_len)
{

    z->work = win;
    z->head = head;
    z->prev = prev;
    z->ll_code = ll_code;
    z->ll_len = ll_len;
    z->d_code = d_code;
    z->d_len = d_len;
    z->hist = 0;
    z->header_sent = EMBED_FALSE;
    Rfc1951V.build_fixed_args.ll_code = z->ll_code;
    Rfc1951V.build_fixed_args.ll_len = z->ll_len;
    Rfc1951V.build_fixed_args.d_code = z->d_code;
    Rfc1951V.build_fixed_args.d_len = z->d_len;
    Rfc1951.build_fixed(work);
}

int protocore_zlib_packet(const embed_u8 *work, SshDeflate *z, const embed_u8 *src, embed_word src_len, embed_u8 *dst,
                          embed_word dst_cap, embed_word *out_len)
{
    int n = 0;
    if (src_len > (embed_word)PROTOCORE_SSH_ZLIB_MAX_IN)
    {
        return -1;
    }

    // Lay [history || input] out contiguously; matches for the input may reach back into history.
    embed_word hist = z->hist;
    if (hist + src_len > SSH_ZLIB_WORK_SIZE)
    {
        n = -1; // sizing invariant (hist <= PROTOCORE_WINDOW, src_len <= MAX_IN) should prevent this
        return n;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = z->work + hist, .src = src, .bytes = src_len);
    embed_word total = hist + src_len;
    const embed_u8 *buf = z->work;

    // Rebuild the hash over the history (search-only) so input matches can reference it.
    for (int b = 0; b < SSH_ZLIB_HASH_SIZE; b++)
    {
        z->head[b] = PROTOCORE_NONE;
    }
    for (embed_word p = 0; p + PROTOCORE_MIN_MATCH <= total && p < hist; p++)
    {
        int h = hash3(buf + p);
        z->prev[p] = z->head[h];
        z->head[h] = (embed_u16)p;
    }

    mmgr_bitor w = EMBED_CALL(bitio.init, BitorumCfg, .out = dst, .cap = dst_cap);

    // RFC 1950 zlib header, one time at stream start: CMF=0x78 (deflate, 32 KB window), FLG=0x9C
    // (default level; FCHECK makes 0x789C divisible by 31). Byte-aligned, before any deflate bits.
    if (!z->header_sent)
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0x78u, .bit_count = 8u);
        EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0x9Cu, .bit_count = 8u);
        z->header_sent = EMBED_TRUE;
    }

    // One fixed-Huffman block that is not the last: BFINAL=0 (1 bit), BTYPE=01 (2 bits, value 1).
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 1);
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 1, .bit_count = 2);

    embed_word i = hist; // emit tokens only for the new input
    while (i < total)
    {
        int best_len = 0;
        int best_dist = 0;

        if (i + PROTOCORE_MIN_MATCH <= total)
        {
            int h = hash3(buf + i);
            embed_u16 cand = z->head[h];
            embed_word max_len = total - i;
            if (max_len > (embed_word)PROTOCORE_MAX_MATCH)
            {
                max_len = PROTOCORE_MAX_MATCH;
            }
            zlib_chain_match(z, buf, i, cand, PROTOCORE_MAX_CHAIN, max_len, &best_len, &best_dist);
        }

        embed_word advance;
        if (best_len >= PROTOCORE_MIN_MATCH)
        {
            Rfc1951V.emit_match_args.w = &w;
            Rfc1951V.emit_match_args.ll_code = z->ll_code;
            Rfc1951V.emit_match_args.ll_len = z->ll_len;
            Rfc1951V.emit_match_args.d_code = z->d_code;
            Rfc1951V.emit_match_args.d_len = z->d_len;
            Rfc1951V.emit_match_args.len = best_len;
            Rfc1951V.emit_match_args.dist = best_dist;
            Rfc1951.emit_match(work);
            advance = (embed_word)best_len;
        }
        else
        {
            Rfc1951V.emit_literal_args.w = &w;
            Rfc1951V.emit_literal_args.ll_code = z->ll_code;
            Rfc1951V.emit_literal_args.ll_len = z->ll_len;
            Rfc1951V.emit_literal_args.b = buf[i];
            Rfc1951.emit_literal(work);
            advance = 1;
        }

        // Insert each consumed position into the hash chains for later matches. The byte comparison
        // above validates every candidate. Thus a stale insert can only cost ratio, never correctness.
        embed_word end = i + advance;
        while (i < end)
        {
            if (i + PROTOCORE_MIN_MATCH <= total)
            {
                int h = hash3(buf + i);
                z->prev[i] = z->head[h];
                z->head[h] = (embed_u16)i;
            }
            i++;
        }
    }

    // End-of-block, then a Z_SYNC_FLUSH: byte-align through an empty stored block. KEEP its
    // 0x00 0x00 0xff 0xff tail on the wire. SSH sends it, and a zlib inflate() flushes at the boundary.
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = z->ll_code[256],
               .bit_count = z->ll_len[256]);                                   // end-of-block symbol
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 1); // BFINAL=0 (empty stored block)
    EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = 0, .bit_count = 2); // BTYPE=00 (stored)
    EMBED_CALL(bitio.align, BitorumCfg, .writer = &w);
    static const embed_u8 sync_marker[4] = {0x00u, 0x00u, 0xffu, 0xffu};
    for (embed_word marker_byte = 0u; marker_byte < EMBED_SIZEOF(sync_marker); marker_byte++)
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = sync_marker[marker_byte], .bit_count = 8u);
    }

    if (w.overflow)
    {
        return -1;
    }

    // Slide the window: keep the last PROTOCORE_WINDOW bytes of [history || input] as history for next time.
    embed_word keep = total;
    if (keep > (embed_word)PROTOCORE_WINDOW)
    {
        keep = PROTOCORE_WINDOW;
    }
    if (keep < total)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = z->work, .src = z->work + total - keep, .bytes = keep);
    }
    z->hist = keep;

    *out_len = w.bytes_written;
    return 0;
}

#endif // PROTOCORE_ENABLE_SSH_ZLIB
