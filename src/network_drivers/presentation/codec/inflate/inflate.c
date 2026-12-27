// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file inflate.c
 * @brief Bounded RFC 1951 DEFLATE decompressor - implementation.
 *
 * A compact canonical-Huffman INFLATE (the classic count[]/symbol[] decode, as
 * in Mark Adler's "puff" reference) written from RFC 1951. Decoding is bit by
 * bit - small and deterministic and not fast, which suits the small messages
 * this serves. All state is on the stack plus a caller-supplied table scratch;
 * the output buffer doubles as the LZ77 window (see inflate.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WS_DEFLATE

#include "inflate.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h" // RFC1951: the sec 3.2.5 tables

EMBED_BEGIN_DECLS

// The longest Huffman code, and the places of the two tables. The fixed literal table has 288 codes (RFC 1951
// sec 3.2.6).
#define PROTOCORE_MAXBITS 15
#define PROTOCORE_MAXLCODES 288
#define PROTOCORE_MAXDCODES 32

// RFC 1951 sec 3.2.7: a dynamic block has 286 literal and length codes at most, and 30 distance codes at most. The
// 5-bit counts can name 288 and 32. Thus the decoder refuses a count past these bounds, as zlib does.
#define PROTOCORE_HLIT_MAX 286
#define PROTOCORE_HDIST_MAX 30
EMBED_STATIC_ASSERT(PROTOCORE_HLIT_MAX <= PROTOCORE_MAXLCODES, "PROTOCORE_HLIT_MAX must fit the literal table");
EMBED_STATIC_ASSERT(PROTOCORE_HDIST_MAX <= PROTOCORE_MAXDCODES, "PROTOCORE_HDIST_MAX must fit the distance table");

// Huffman decoding table: count[len] = #codes of that length, symbol[] = symbols
// in canonical order. Both point into the caller's table scratch.
typedef struct
{
    short *count;
    short *symbol;
} Huffman;

// All the table memory inflate_raw() needs, laid over the caller's scratch.
typedef struct
{
    short lcount[PROTOCORE_MAXBITS + 1];
    short lsym[PROTOCORE_MAXLCODES];
    short dcount[PROTOCORE_MAXBITS + 1];
    short dsym[PROTOCORE_MAXDCODES];
    short lengths[PROTOCORE_MAXLCODES + PROTOCORE_MAXDCODES]; // code lengths during construction
} Tables;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Tables) <= INFLATE_SCRATCH_SIZE, "bump INFLATE_SCRATCH_SIZE");

// Decoder state.
typedef struct
{
    embed_u8 *out;      // output buffer (also the back-reference window)
    embed_word outcap;  // capacity
    embed_word outcnt;  // bytes written
    const embed_u8 *in; // input
    embed_word inlen;
    embed_word incnt; // bytes consumed
    int bitbuf;       // bit accumulator (LSB first)
    int bitcnt;       // bits available in bitbuf
    embed_bool err;   // ran out of input mid-element
} State;

// Pull @p need bits (LSB first). On end-of-input sets s->err and returns 0.
static int bits(State *s, int need)
{
    long val = s->bitbuf;
    while (s->bitcnt < need)
    {
        if (s->incnt >= s->inlen)
        {
            s->err = EMBED_TRUE;
            return 0;
        }
        val |= (long)(s->in[s->incnt++]) << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = (int)(val >> need);
    s->bitcnt -= need;
    return (int)(val & ((1L << need) - 1));
}

// Decodes one symbol with the canonical Huffman table. -1 where the input ends, and for a code that the table does not
// have.
static int decode(State *s, const Huffman *h)
{
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= PROTOCORE_MAXBITS; len++)
    {
        code |= bits(s, 1);
        if (s->err)
        {
            return -1;
        }
        int count = h->count[len];
        if (code - count < first) // length len codes start at 'first'
        {
            return h->symbol[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1; // ran past PROTOCORE_MAXBITS without a match
}

// Build a Huffman table from code lengths. Returns 0 if complete, >0 if
// incomplete (left-over codes), <0 if over-subscribed.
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
        return 0; // no codes at all -> complete (empty)
    }

    int left = 1;
    for (int len = 1; len <= PROTOCORE_MAXBITS; len++)
    {
        left <<= 1;
        left -= h->count[len];
        if (left < 0)
        {
            return left; // over-subscribed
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

    return left; // 0 = complete, >0 = incomplete
}

// Decode literal/length + distance codes into the output. Returns 0 on the
// end-of-block symbol, INFLATE_ERR_MALFORMED, or INFLATE_ERR_OVERFLOW.
static InflateResult codes(State *s, const Huffman *lencode, const Huffman *distcode)
{
    int symbol;
    do
    {
        symbol = decode(s, lencode);
        if (symbol < 0)
        {
            return INFLATE_ERR_MALFORMED;
        }
        if (symbol < 256)
        {
            if (s->outcnt >= s->outcap)
            {
                return INFLATE_ERR_OVERFLOW;
            }
            s->out[s->outcnt++] = (embed_u8)symbol;
        }
        else if (symbol > 256)
        {
            symbol -= 257;
            if (symbol >= 29)
            {
                return INFLATE_ERR_MALFORMED; // invalid length code (286/287)
            }
            int len = Rfc1951V.len_base[symbol] + bits(s, Rfc1951V.len_extra[symbol]);
            if (s->err)
            {
                return INFLATE_ERR_MALFORMED;
            }

            // Each distance code has PROTOCORE_HDIST_MAX symbols at most. Thus a symbol that decodes names a distance.
            symbol = decode(s, distcode);
            if (symbol < 0)
            {
                return INFLATE_ERR_MALFORMED;
            }
            embed_word dist = (embed_word)(Rfc1951V.dist_base[symbol] + bits(s, Rfc1951V.dist_extra[symbol]));
            if (s->err)
            {
                return INFLATE_ERR_MALFORMED;
            }
            if (dist > s->outcnt)
            {
                return INFLATE_ERR_MALFORMED; // reference before start of output
            }
            if (len > (int)(s->outcap - s->outcnt))
            {
                return INFLATE_ERR_OVERFLOW;
            }
            for (int k = 0; k < len; k++)
            {
                s->out[s->outcnt] = s->out[s->outcnt - dist];
                s->outcnt++;
            }
        }
    } while (symbol != 256); // 256 = end of block
    return INFLATE_OK;
}

// Uncompressed (stored) block: byte-align, read LEN/NLEN, copy LEN bytes.
static InflateResult stored(State *s)
{
    s->bitbuf = 0;
    s->bitcnt = 0; // discard bits to the next byte boundary
    if (s->incnt + 4 > s->inlen)
    {
        return INFLATE_ERR_MALFORMED;
    }
    int len = s->in[s->incnt] | (s->in[s->incnt + 1] << 8);
    int nlen = s->in[s->incnt + 2] | (s->in[s->incnt + 3] << 8);
    s->incnt += 4;
    if ((len ^ nlen) != 0xFFFF)
    {
        return INFLATE_ERR_MALFORMED; // NLEN must be ones-complement of LEN
    }
    if (s->incnt + (embed_word)len > s->inlen)
    {
        return INFLATE_ERR_MALFORMED;
    }
    if ((embed_word)len > s->outcap - s->outcnt)
    {
        return INFLATE_ERR_OVERFLOW;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->out + s->outcnt, .src = s->in + s->incnt, .bytes = (embed_word)len);
    s->incnt += (embed_word)len;
    s->outcnt += (embed_word)len;
    return INFLATE_OK;
}

// Fixed-Huffman block (RFC 1951 sec 3.2.6).
static InflateResult fixed(State *s, Huffman *lencode, Huffman *distcode, short *lengths)
{
    int sym = 0;
    for (; sym < 144; sym++)
    {
        lengths[sym] = 8;
    }
    for (; sym < 256; sym++)
    {
        lengths[sym] = 9;
    }
    for (; sym < 280; sym++)
    {
        lengths[sym] = 7;
    }
    for (; sym < 288; sym++)
    {
        lengths[sym] = 8;
    }
    construct(lencode, lengths, 288);
    for (sym = 0; sym < 30; sym++)
    {
        lengths[sym] = 5;
    }
    construct(distcode, lengths, 30);
    return codes(s, lencode, distcode);
}

// Dynamic-Huffman block (RFC 1951 sec 3.2.7).
static InflateResult dynamic(State *s, Huffman *lencode, Huffman *distcode, short *lengths)
{
    static const short ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

    int nlen = bits(s, 5) + 257;
    int ndist = bits(s, 5) + 1;
    int ncode = bits(s, 4) + 4;
    if (s->err)
    {
        return INFLATE_ERR_MALFORMED;
    }
    if (nlen > PROTOCORE_HLIT_MAX || ndist > PROTOCORE_HDIST_MAX)
    {
        return INFLATE_ERR_MALFORMED;
    }

    // Code-length code lengths, in the permuted order.
    int index;
    for (index = 0; index < ncode; index++)
    {
        lengths[ORDER[index]] = (short)bits(s, 3);
    }
    if (s->err)
    {
        return INFLATE_ERR_MALFORMED;
    }
    for (; index < 19; index++)
    {
        lengths[ORDER[index]] = 0;
    }

    // Build the code-length code (reuse lencode temporarily); it must be complete.
    if (construct(lencode, lengths, 19) != 0)
    {
        return INFLATE_ERR_MALFORMED;
    }

    // Read the literal/length and distance code lengths.
    index = 0;
    while (index < nlen + ndist)
    {
        int symbol = decode(s, lencode);
        if (symbol < 0)
        {
            return INFLATE_ERR_MALFORMED;
        }
        if (symbol < 16)
        {
            lengths[index++] = (short)symbol;
            continue;
        }
        int repeat_len = 0;
        int repeat;
        if (symbol == 16)
        {
            if (index == 0)
            {
                return INFLATE_ERR_MALFORMED; // no previous length to repeat
            }
            repeat_len = lengths[index - 1];
            repeat = 3 + bits(s, 2);
        }
        else if (symbol == 17)
        {
            repeat = 3 + bits(s, 3);
        }
        else // symbol == 18
        {
            repeat = 11 + bits(s, 7);
        }
        if (s->err)
        {
            return INFLATE_ERR_MALFORMED;
        }
        if (index + repeat > nlen + ndist)
        {
            return INFLATE_ERR_MALFORMED; // repeat past the end
        }
        while (repeat--)
        {
            lengths[index++] = (short)repeat_len;
        }
    }

    if (lengths[256] == 0)
    {
        return INFLATE_ERR_MALFORMED; // no end-of-block code
    }

    // Build the literal/length and distance tables.
    int err = construct(lencode, lengths, nlen);
    if (err && (err < 0 || nlen != lencode->count[0] + lencode->count[1]))
    {
        return INFLATE_ERR_MALFORMED;
    }
    err = construct(distcode, lengths + nlen, ndist);
    if (err && (err < 0 || ndist != distcode->count[0] + distcode->count[1]))
    {
        return INFLATE_ERR_MALFORMED; // incomplete distance code (ok only for 0/1 codes)
    }

    return codes(s, lencode, distcode);
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_inflate_raw(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *src = InflateV.raw_args.src;
    embed_word src_len = InflateV.raw_args.src_len;
    embed_u8 *dst = InflateV.raw_args.dst;
    embed_word dst_cap = InflateV.raw_args.dst_cap;
    embed_word *out_len = InflateV.raw_args.out_len;
    void *scratch = InflateV.raw_args.scratch;
    embed_word scratch_len = InflateV.raw_args.scratch_len;

    if (scratch_len < INFLATE_SCRATCH_SIZE)
    {
        InflateV.value = INFLATE_ERR_SCRATCH;
        return;
    }

    Tables *t = (Tables *)scratch;
    Huffman lencode = {t->lcount, t->lsym};
    Huffman distcode = {t->dcount, t->dsym};

    State s;
    s.out = dst;
    s.outcap = dst_cap;
    s.outcnt = 0;
    s.in = src;
    s.inlen = src_len;
    s.incnt = 0;
    s.bitbuf = 0;
    s.bitcnt = 0;
    s.err = EMBED_FALSE;

    int last = 0;
    do
    {
        // Clean end-of-input at a block boundary: permessage-deflate streams have
        // no final block. Thus this (not BFINAL) is the normal termination.
        if (s.incnt >= s.inlen && s.bitcnt == 0)
        {
            break;
        }

        last = bits(&s, 1);
        int type = bits(&s, 2);
        if (s.err)
        {
            InflateV.value = INFLATE_ERR_MALFORMED;
            return;
        }

        InflateResult rc;
        if (type == 0)
        {
            rc = stored(&s);
        }
        else if (type == 1)
        {
            rc = fixed(&s, &lencode, &distcode, t->lengths);
        }
        else if (type == 2)
        {
            rc = dynamic(&s, &lencode, &distcode, t->lengths);
        }
        else
        {
            InflateV.value = INFLATE_ERR_MALFORMED; // RFC 1951 sec 3.2.3: type 3 is an error
            return;
        }

        if (rc != INFLATE_OK)
        {
            InflateV.value = rc;
            return;
        }
    } while (!last);

    *out_len = s.outcnt;
    InflateV.value = INFLATE_OK;
}

/** @brief The operands and the outcome. */
InflateVars InflateV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WS_DEFLATE
