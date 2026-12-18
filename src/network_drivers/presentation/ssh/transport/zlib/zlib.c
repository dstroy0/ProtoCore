// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static inline int hash3(const uint8_t *p)
{
    return (int)(((uint32_t)p[0] << 10 ^ (uint32_t)p[1] << 5 ^ (uint32_t)p[2]) & PROTOCORE_HASH_MASK);
}

// Walk the hash chain from cand (newest-first) for the longest match of buf[i..] within PROTOCORE_WINDOW.
// Writes the best match length/distance found (both 0 if none).
static void zlib_chain_match(const SshDeflate *z, const uint8_t *buf, size_t i, uint16_t cand, int chain,
                             size_t max_len, int *best_len, int *best_dist)
{
    *best_len = 0;
    *best_dist = 0;
    // The chain is newest-first. Thus the walk stops at the first candidate past the window, and at a match of max_len.
    while (cand != PROTOCORE_NONE && chain > 0 && i - cand <= (size_t)PROTOCORE_WINDOW && (size_t)*best_len < max_len)
    {
        chain--;
        const size_t dist = i - cand;
        size_t l = 0;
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

void protocore_zlib_init(const uint8_t *work, SshDeflate *z, uint8_t *win, uint16_t *head, uint16_t *prev,
                         uint16_t *ll_code, uint8_t *ll_len, uint16_t *d_code, uint8_t *d_len)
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

int protocore_zlib_packet(const uint8_t *work, SshDeflate *z, const uint8_t *src, size_t src_len, uint8_t *dst,
                          size_t dst_cap, size_t *out_len)
{
    int n = 0;
    if (src_len > (size_t)PROTOCORE_SSH_ZLIB_MAX_IN)
    {
        return -1;
    }

    // Lay [history || input] out contiguously; matches for the input may reach back into history.
    size_t hist = z->hist;
    if (hist + src_len > SSH_ZLIB_WORK_SIZE)
    {
        n = -1; // sizing invariant (hist <= PROTOCORE_WINDOW, src_len <= MAX_IN) should prevent this
        return n;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = z->work + hist, .src = src, .bytes = src_len);
    size_t total = hist + src_len;
    const uint8_t *buf = z->work;

    // Rebuild the hash over the history (search-only) so input matches can reference it.
    for (int b = 0; b < SSH_ZLIB_HASH_SIZE; b++)
    {
        z->head[b] = PROTOCORE_NONE;
    }
    for (size_t p = 0; p + PROTOCORE_MIN_MATCH <= total && p < hist; p++)
    {
        int h = hash3(buf + p);
        z->prev[p] = z->head[h];
        z->head[h] = (uint16_t)p;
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

    size_t i = hist; // emit tokens only for the new input
    while (i < total)
    {
        int best_len = 0;
        int best_dist = 0;

        if (i + PROTOCORE_MIN_MATCH <= total)
        {
            int h = hash3(buf + i);
            uint16_t cand = z->head[h];
            size_t max_len = total - i;
            if (max_len > (size_t)PROTOCORE_MAX_MATCH)
            {
                max_len = PROTOCORE_MAX_MATCH;
            }
            zlib_chain_match(z, buf, i, cand, PROTOCORE_MAX_CHAIN, max_len, &best_len, &best_dist);
        }

        size_t advance;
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
            advance = (size_t)best_len;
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
        size_t end = i + advance;
        while (i < end)
        {
            if (i + PROTOCORE_MIN_MATCH <= total)
            {
                int h = hash3(buf + i);
                z->prev[i] = z->head[h];
                z->head[h] = (uint16_t)i;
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
    static const uint8_t sync_marker[4] = {0x00u, 0x00u, 0xffu, 0xffu};
    for (size_t marker_byte = 0u; marker_byte < sizeof(sync_marker); marker_byte++)
    {
        EMBED_CALL(bitio.put, BitorumCfg, .writer = &w, .val = sync_marker[marker_byte], .bit_count = 8u);
    }

    if (w.overflow)
    {
        return -1;
    }

    // Slide the window: keep the last PROTOCORE_WINDOW bytes of [history || input] as history for next time.
    size_t keep = total;
    if (keep > (size_t)PROTOCORE_WINDOW)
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
