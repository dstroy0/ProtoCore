// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file inflate.c
 * @brief RFC 1951 inflate: stored, fixed and dynamic Huffman blocks.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSH_ZLIB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h" // the sec 3.2.5 tables
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/inflate/inflate.h"

EMBED_BEGIN_DECLS

#define PROTOCORE_MAXBITS 15
#define PROTOCORE_MAXLCODES 288
#define PROTOCORE_MAXDCODES 32

// RFC 1951 sec 3.2.7: a dynamic block has 286 literal and length codes at most, and 30 distance codes at most. The
// 5-bit counts can name 288 and 32. Thus the decoder refuses a count past these bounds, as zlib does.
#define PROTOCORE_HLIT_MAX 286
#define PROTOCORE_HDIST_MAX 30
_Static_assert(PROTOCORE_HLIT_MAX <= PROTOCORE_MAXLCODES, "PROTOCORE_HLIT_MAX must fit the literal table");
_Static_assert(PROTOCORE_HDIST_MAX <= PROTOCORE_MAXDCODES, "PROTOCORE_HDIST_MAX must fit the distance table");

// Block decode outcomes.
#define PROTOCORE_BLK_OK 0   // a whole block decoded
#define PROTOCORE_BLK_NEED 1 // ran out of input mid-block (roll back to the boundary, wait for more)
#define PROTOCORE_BLK_ERR 2  // malformed stream or output overflow

// Huffman table scratch (stack-resident per call; the decoder rebuilds it per block since no block
// state persists across packets).
typedef struct
{
    short lcount[PROTOCORE_MAXBITS + 1];
    short lsym[PROTOCORE_MAXLCODES];
    short dcount[PROTOCORE_MAXBITS + 1];
    short dsym[PROTOCORE_MAXDCODES];
    short lengths[PROTOCORE_MAXLCODES + PROTOCORE_MAXDCODES];
} Tables;

typedef struct
{
    short *count;
    short *symbol;
} Huffman;

// Bit reader over the two-segment logical stream (carried tail ++ this packet), LSB first.
typedef struct
{
    const embed_u8 *seg0;
    embed_word n0;
    const embed_u8 *seg1;
    embed_word n1;
    embed_word bitpos; // current bit offset into the logical stream
    embed_word nbits;  // total bits available
    embed_bool underflow;
} BitIn;

static inline embed_u8 logical_byte(const embed_u8 *seg0, embed_word n0, const embed_u8 *seg1, embed_word i)
{
    return i < n0 ? seg0[i] : seg1[i - n0];
}

// Pull @p need bits (LSB first). On end-of-input sets underflow and returns what it has.
static int getbits(BitIn *b, int need)
{
    int v = 0;
    for (int i = 0; i < need; i++)
    {
        if (b->bitpos >= b->nbits)
        {
            b->underflow = EMBED_TRUE;
            return v;
        }
        embed_word byte = b->bitpos >> 3;
        int bit = (int)(b->bitpos & 7u);
        v |= ((logical_byte(b->seg0, b->n0, b->seg1, byte) >> bit) & 1) << i;
        b->bitpos++;
    }
    return v;
}

// Decode one canonical-Huffman symbol; -1 on an invalid code, underflow flagged on end-of-input.
static int hdecode(BitIn *b, const Huffman *h)
{
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= PROTOCORE_MAXBITS; len++)
    {
        code |= getbits(b, 1);
        if (b->underflow)
        {
            return -1;
        }
        int count = h->count[len];
        if (code - count < first)
        {
            return h->symbol[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

// Build a canonical-Huffman table from code lengths. 0 = complete, >0 = incomplete, <0 = over-subscribed.
static int construct(Huffman *h, const short *lengths, int n)
{
    for (int len = 0; len <= PROTOCORE_MAXBITS; len++)
    {
        h->count[len] = 0;
    }
    for (int sym = 0; sym < n; sym++)
    {
        h->count[lengths[sym]]++;
    }
    if (h->count[0] == n)
    {
        return 0;
    }
    int left = 1;
    for (int len = 1; len <= PROTOCORE_MAXBITS; len++)
    {
        left <<= 1;
        left -= h->count[len];
        if (left < 0)
        {
            return left;
        }
    }
    short offs[PROTOCORE_MAXBITS + 1];
    offs[1] = 0;
    for (int len = 1; len < PROTOCORE_MAXBITS; len++)
    {
        offs[len + 1] = offs[len] + h->count[len];
    }
    for (int sym = 0; sym < n; sym++)
    {
        if (lengths[sym] != 0)
        {
            h->symbol[offs[lengths[sym]]++] = (short)sym;
        }
    }
    return left;
}

// Output one byte to the caller buffer and the circular window; flags overflow when dst is full.
typedef struct
{
    embed_u8 *dst;
    embed_word cap;
    embed_word cnt;
    SshInflate *z;
    embed_bool overflow;
} OutCtx;

static void put_byte(OutCtx *o, embed_u8 byte)
{
    if (o->cnt >= o->cap)
    {
        o->overflow = EMBED_TRUE;
        return;
    }
    o->dst[o->cnt++] = byte;
    o->z->window[o->z->wpos] = byte;
    o->z->wpos = (o->z->wpos + 1u) & (SSH_INFLATE_WINDOW - 1u);
    if (o->z->whist < SSH_INFLATE_WINDOW)
    {
        o->z->whist++;
    }
}

// Literal/length + distance decode into the output/window. PROTOCORE_BLK_OK on end-of-block.
static int do_codes(BitIn *b, OutCtx *o, const Huffman *lc, const Huffman *dc)
{
    for (;;)
    {
        int sym = hdecode(b, lc);
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        if (sym < 0)
        {
            return PROTOCORE_BLK_ERR;
        }
        if (sym == 256)
        {
            return PROTOCORE_BLK_OK; // end of block
        }
        if (sym < 256)
        {
            put_byte(o, (embed_u8)sym);
            if (o->overflow)
            {
                return PROTOCORE_BLK_ERR;
            }
            continue;
        }
        sym -= 257;
        if (sym >= 29)
        {
            return PROTOCORE_BLK_ERR;
        }
        int len = Rfc1951V.len_base[sym] + getbits(b, Rfc1951V.len_extra[sym]);
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        int dsym = hdecode(b, dc);
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        // Each distance code has PROTOCORE_HDIST_MAX symbols at most. Thus a symbol that decodes names a distance.
        if (dsym < 0)
        {
            return PROTOCORE_BLK_ERR;
        }
        embed_word dist = (embed_word)(Rfc1951V.dist_base[dsym] + getbits(b, Rfc1951V.dist_extra[dsym]));
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        // Each distance base is 1 or more. Thus the test reads only the history.
        if (dist > o->z->whist)
        {
            return PROTOCORE_BLK_ERR; // back-reference before the start of the window history
        }
        for (int k = 0; k < len; k++)
        {
            embed_u32 idx = (o->z->wpos - (embed_u32)dist) & (SSH_INFLATE_WINDOW - 1u);
            put_byte(o, o->z->window[idx]);
            if (o->overflow)
            {
                return PROTOCORE_BLK_ERR;
            }
        }
    }
}

// Uncompressed (stored) block: align to the next byte, read LEN/NLEN, copy LEN literal bytes.
static int do_stored(BitIn *b, OutCtx *o)
{
    // Discard the bits to the byte boundary. A position on a boundary stays where it is.
    b->bitpos = (b->bitpos + 7u) & ~(embed_word)7u;
    if (b->bitpos + 32u > b->nbits)
    {
        return PROTOCORE_BLK_NEED;
    }
    int len = getbits(b, 16);
    int nlen = getbits(b, 16);
    if ((len ^ nlen) != 0xFFFF)
    {
        return PROTOCORE_BLK_ERR;
    }
    if (b->bitpos + (embed_word)len * 8u > b->nbits)
    {
        return PROTOCORE_BLK_NEED;
    }
    for (int k = 0; k < len; k++)
    {
        put_byte(o, (embed_u8)getbits(b, 8));
        if (o->overflow)
        {
            return PROTOCORE_BLK_ERR;
        }
    }
    return PROTOCORE_BLK_OK;
}

// Fixed-Huffman block (RFC 1951 sec 3.2.6).
static int do_fixed(BitIn *b, OutCtx *o, Tables *t)
{
    Huffman lc = {t->lcount, t->lsym};
    Huffman dc = {t->dcount, t->dsym};
    int sym = 0;
    for (; sym < 144; sym++)
    {
        t->lengths[sym] = 8;
    }
    for (; sym < 256; sym++)
    {
        t->lengths[sym] = 9;
    }
    for (; sym < 280; sym++)
    {
        t->lengths[sym] = 7;
    }
    for (; sym < 288; sym++)
    {
        t->lengths[sym] = 8;
    }
    construct(&lc, t->lengths, 288);
    for (sym = 0; sym < 30; sym++)
    {
        t->lengths[sym] = 5;
    }
    construct(&dc, t->lengths, 30);
    return do_codes(b, o, &lc, &dc);
}

// Dynamic-Huffman block (RFC 1951 sec 3.2.7). A NEED rolls the whole block back, and the next packet
// decodes it again. Thus each attempt builds the tables again from the start, and keeps no partial state.
static int do_dynamic(BitIn *b, OutCtx *o, Tables *t)
{
    static const short ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    Huffman lc = {t->lcount, t->lsym};
    Huffman dc = {t->dcount, t->dsym};

    // The three counts: literal and length codes, distance codes, and code-length codes
    int nlen = getbits(b, 5) + 257;
    int ndist = getbits(b, 5) + 1;
    int ncode = getbits(b, 4) + 4;
    if (b->underflow)
    {
        return PROTOCORE_BLK_NEED;
    }
    if (nlen > PROTOCORE_HLIT_MAX || ndist > PROTOCORE_HDIST_MAX)
    {
        return PROTOCORE_BLK_ERR;
    }

    int index;
    for (index = 0; index < ncode; index++)
    {
        t->lengths[ORDER[index]] = (short)getbits(b, 3);
    }
    if (b->underflow)
    {
        return PROTOCORE_BLK_NEED;
    }
    for (; index < 19; index++)
    {
        t->lengths[ORDER[index]] = 0;
    }
    if (construct(&lc, t->lengths, 19) != 0)
    {
        return PROTOCORE_BLK_ERR; // the code-length code must be complete
    }

    // The lengths of the two codes are one run. A repeat can go from the first code into the second.
    index = 0;
    while (index < nlen + ndist)
    {
        int symbol = hdecode(b, &lc);
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        if (symbol < 0)
        {
            return PROTOCORE_BLK_ERR;
        }
        if (symbol < 16)
        {
            t->lengths[index++] = (short)symbol;
            continue;
        }
        int repeat_len = 0;
        int repeat;
        if (symbol == 16)
        {
            if (index == 0)
            {
                return PROTOCORE_BLK_ERR;
            }
            repeat_len = t->lengths[index - 1];
            repeat = 3 + getbits(b, 2);
        }
        else if (symbol == 17)
        {
            repeat = 3 + getbits(b, 3);
        }
        else
        {
            repeat = 11 + getbits(b, 7);
        }
        if (b->underflow)
        {
            return PROTOCORE_BLK_NEED;
        }
        if (index + repeat > nlen + ndist)
        {
            return PROTOCORE_BLK_ERR;
        }
        while (repeat--)
        {
            t->lengths[index++] = (short)repeat_len;
        }
    }
    if (t->lengths[256] == 0)
    {
        return PROTOCORE_BLK_ERR; // no end-of-block code
    }

    // An incomplete code is legal only when it has one symbol
    int err = construct(&lc, t->lengths, nlen);
    if (err && (err < 0 || nlen != lc.count[0] + lc.count[1]))
    {
        return PROTOCORE_BLK_ERR;
    }
    err = construct(&dc, t->lengths + nlen, ndist);
    if (err && (err < 0 || ndist != dc.count[0] + dc.count[1]))
    {
        return PROTOCORE_BLK_ERR;
    }
    return do_codes(b, o, &lc, &dc);
}

// Decode one whole block (header + body). PROTOCORE_BLK_NEED restores nothing itself; the caller rolls back.
static int do_block(BitIn *b, OutCtx *o, Tables *t)
{
    getbits(b, 1); // BFINAL: SSH streams flush and do not finish. Thus the decoder ignores it.
    int type = getbits(b, 2);
    if (b->underflow)
    {
        return PROTOCORE_BLK_NEED;
    }
    if (type == 0)
    {
        return do_stored(b, o);
    }
    if (type == 1)
    {
        return do_fixed(b, o, t);
    }
    if (type == 2)
    {
        return do_dynamic(b, o, t);
    }
    return PROTOCORE_BLK_ERR; // RFC 1951 keeps type 3 as a reserved value
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_ssh_inflate_init(const embed_u8 *work)
{
    (void)work;
    SshInflate *z = SshInflaterV.init_args.z;
    embed_u8 *window = SshInflaterV.init_args.window;

    z->window = window;
    z->wpos = 0;
    z->whist = 0;
    z->carry_len = 0;
    z->bit_off = 0;
    z->header_seen = EMBED_FALSE;
}

void protocore_ssh_inflate_packet(const embed_u8 *work)
{
    (void)work;
    SshInflate *z = SshInflaterV.packet_args.z;
    const embed_u8 *src = SshInflaterV.packet_args.src;
    embed_word src_len = SshInflaterV.packet_args.src_len;
    embed_u8 *dst = SshInflaterV.packet_args.dst;
    embed_word dst_cap = SshInflaterV.packet_args.dst_cap;
    embed_word *out_len = SshInflaterV.packet_args.out_len;

    if (!z || (src_len && !src) || !out_len)
    {
        SshInflaterV.n = -1;
        return;
    }

    BitIn b;
    b.seg0 = z->carry;
    b.n0 = z->carry_len;
    b.seg1 = src;
    b.n1 = src_len;
    b.nbits = ((embed_word)z->carry_len + src_len) * 8u;
    b.bitpos = z->bit_off;
    b.underflow = EMBED_FALSE;

    OutCtx o;
    o.dst = dst;
    o.cap = dst_cap;
    o.cnt = 0;
    o.z = z;
    o.overflow = EMBED_FALSE;

    // RFC 1950 zlib header, one time for each stream: CM=8 (deflate) + the mod-31 check. The decoder
    // does not check CINFO (the window size of the peer). It always has the full 32 KB window, which
    // covers any CINFO.
    if (!z->header_seen)
    {
        if (b.nbits - b.bitpos < 16u)
        {
            // Fewer than the 2 header bytes arrived; carry them whole and wait for more. Thus the carry holds 1 byte
            // at most.
            _Static_assert(SSH_INFLATE_CARRY >= 1u, "SSH_INFLATE_CARRY must hold the first header byte");
            embed_word rem = (embed_word)z->carry_len + src_len;
            embed_u8 tmp[SSH_INFLATE_CARRY];
            for (embed_word i = 0; i < rem; i++)
            {
                tmp[i] = logical_byte(z->carry, z->carry_len, src, i);
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = z->carry, .src = tmp, .bytes = rem);
            z->carry_len = (embed_u8)rem;
            z->bit_off = 0;
            *out_len = 0;
            SshInflaterV.n = 0;
            return;
        }
        int cmf = getbits(&b, 8);
        int flg = getbits(&b, 8);
        if ((cmf & 0x0F) != 8)
        {
            SshInflaterV.n = -1; // compression method must be DEFLATE
            return;
        }
        if ((((unsigned)cmf << 8) | (unsigned)flg) % 31u != 0u)
        {
            SshInflaterV.n = -1; // header checksum
            return;
        }
        if (flg & 0x20)
        {
            SshInflaterV.n = -1; // SSH does not use a preset dictionary (FDICT)
            return;
        }
        z->header_seen = EMBED_TRUE;
    }

    Tables tbl;
    embed_word boundary = b.bitpos; // bit position of the last decoded block boundary

    // The loop stops when the input ends at a boundary, or when a block does not decode whole.
    int st = PROTOCORE_BLK_OK;
    while (st == PROTOCORE_BLK_OK && b.bitpos < b.nbits)
    {
        const embed_word cp_bit = b.bitpos;
        const embed_word cp_cnt = o.cnt;
        const embed_u32 cp_wpos = z->wpos;
        const embed_u32 cp_whist = z->whist;

        st = do_block(&b, &o, &tbl);
        if (st == PROTOCORE_BLK_OK)
        {
            boundary = b.bitpos;
        }
        else if (st == PROTOCORE_BLK_NEED)
        {
            // Roll the incomplete block back to its boundary. It decodes again with the next packet.
            b.bitpos = cp_bit;
            o.cnt = cp_cnt;
            z->wpos = cp_wpos;
            z->whist = cp_whist;
            boundary = cp_bit;
        }
    }
    if (st == PROTOCORE_BLK_ERR)
    {
        SshInflaterV.n = -1;
        return;
    }

    // Carry the bytes from the last boundary onward (the incomplete flush block).
    embed_word bstart_byte = boundary >> 3;
    embed_word total_bytes = (embed_word)z->carry_len + src_len;
    embed_word rem = total_bytes - bstart_byte;
    if (rem > SSH_INFLATE_CARRY)
    {
        SshInflaterV.n = -1; // the peer did not flush at a block boundary within the tail bound
        return;
    }
    embed_u8 tmp[SSH_INFLATE_CARRY];
    for (embed_word i = 0; i < rem; i++)
    {
        tmp[i] = logical_byte(z->carry, z->carry_len, src, bstart_byte + i);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = z->carry, .src = tmp, .bytes = rem);
    z->carry_len = (embed_u8)rem;
    z->bit_off = (embed_u8)(boundary & 7u);

    *out_len = o.cnt;
    SshInflaterV.n = 0;
}

/** @brief The operands and the outcome. */
SshInflaterVars SshInflaterV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_ZLIB
