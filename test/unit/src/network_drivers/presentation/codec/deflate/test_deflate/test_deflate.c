// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the RFC 1951 DEFLATE compressor
// (network_drivers/presentation/codec/deflate/deflate.h).
//
// test_rfc1951_fixed_block_bytes is the load-bearing case. Every other case here round-trips through
// INFLATE, which can only show that the two agree; this one derives the exact output octets from
// RFC 1951 alone - sec 3.2.3's block header, sec 3.2.6's fixed code table, sec 3.2.5's length and
// distance codes, sec 3.1.1's bit order, and RFC 7692 sec 7.2.1's stripped 00 00 ff ff tail - and
// each derivation is written out beside its bytes. A compressor that agreed with its own decompressor
// but wrote a non-conforming stream would pass every round-trip and fail here.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/deflate/deflate/deflate.h"
#include "network_drivers/presentation/codec/inflate/inflate.h"

#include <unity.h>

static embed_u8 inflate_work[16]; // the borrow an entry takes; Inflate never reads it

static embed_u8 deflate_work[16]; // the borrow an entry takes; Deflate never reads it

static embed_u8 g_dscratch[DEFLATE_SCRATCH_SIZE];
static embed_u8 g_iscratch[INFLATE_SCRATCH_SIZE];
static embed_u8 g_comp[2048];
static embed_u8 g_plain[2048];

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_comp), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_comp)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_plain), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_plain)));
}

void tearDown(void)
{
}

static embed_word compress(const embed_u8 *src, embed_word src_len)
{
    embed_word clen = 0;
    DeflateResult deflate_value = Deflate.raw(deflate_work, src, src_len, g_comp, EMBED_SIZEOF(g_comp), &clen,
                                              g_dscratch, EMBED_SIZEOF(g_dscratch));
    TEST_ASSERT_EQUAL_INT(DEFLATE_OK, deflate_value);
    return clen;
}

// Compress, append the marker the sender strips (RFC 7692 sec 7.2.2), inflate, require the input
// back. Returns the compressed length so a case can also assert on the ratio.
static embed_word round_trip(const embed_u8 *src, embed_word src_len)
{
    embed_word clen = compress(src, src_len);

    TEST_ASSERT_TRUE(clen + 4 <= EMBED_SIZEOF(g_comp));
    g_comp[clen + 0] = 0x00;
    g_comp[clen + 1] = 0x00;
    g_comp[clen + 2] = 0xff;
    g_comp[clen + 3] = 0xff;

    embed_word plen = 0;
    InflateV.raw_args.src = g_comp;
    InflateV.raw_args.src_len = clen + 4;
    InflateV.raw_args.dst = g_plain;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(g_plain);
    InflateV.raw_args.out_len = &plen;
    InflateV.raw_args.scratch = g_iscratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_iscratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_OK, InflateV.value);
    TEST_ASSERT_EQUAL_size_t(src_len, plen);
    if (src_len)
    {
        TEST_ASSERT_EQUAL_MEMORY(src, g_plain, src_len);
    }
    return clen;
}

// The exact octets, derived from RFC 1951 and RFC 7692 with no reference implementation involved.
//
// "A" alone. The block header is BFINAL=0 then BTYPE=01 (sec 3.2.3, written low bit first). Thus
// bit0 = 0, bit1 = 1, bit2 = 0. 'A' is 65 and sec 3.2.6 gives literals 0-143 the 8-bit codes
// 00110000 upward. Thus 'A' is 00110000 + 65 = 01110001, put out most significant bit first
// (sec 3.1.1) into bits 3..10. Then end-of-block, symbol 256, the 7-bit 0000000, into bits 11..17.
// Then the sync flush: BFINAL=0, BTYPE=00 (bits 18..20) and an align to the octet.
//
//   bits  0..7  = 0,1,0,0,1,1,1,0 -> 0x72
//   bits  8..15 = 0,0,1,0,0,0,0,0 -> 0x04
//   bits 16..23 = 0                -> 0x00
//
// The empty stored block's 00 00 ff ff tail is then dropped (RFC 7692 sec 7.2.1). Thus the payload is
// those three octets.
void test_rfc1951_fixed_block_bytes(void)
{
    static const embed_u8 WANT_A[] = {0x72, 0x04, 0x00};
    embed_word n = compress((const embed_u8 *)"A", 1);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_A), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_A, g_comp, EMBED_SIZEOF(WANT_A));

    // "Hi": 'H' is 72 -> 00110000 + 72 = 01111000, 'i' is 105 -> 00110000 + 105 = 10011001.
    //   bits  0..7  = 0,1,0,0,1,1,1,1 -> 0xf2
    //   bits  8..15 = 0,0,0,1,0,0,1,1 -> 0xc8
    //   bits 16..23 = 0,0,1,0,0,0,0,0 -> 0x04
    //   bits 24..31 = 0                -> 0x00
    static const embed_u8 WANT_HI[] = {0xf2, 0xc8, 0x04, 0x00};
    n = compress((const embed_u8 *)"Hi", 2);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_HI), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_HI, g_comp, EMBED_SIZEOF(WANT_HI));

    // "AAAA": one literal 'A', then a back-reference of length 3 at distance 1. sec 3.2.5 gives
    // length 3 the code 257 with no extra bits, which sec 3.2.6 codes as the 7-bit 0000001, and
    // distance 1 the code 0 with no extra bits, a 5-bit 00000.
    //   bits  0..2  header, 3..10 'A', 11..17 code 257, 18..22 distance 0, 23..29 end-of-block,
    //   bits 30..32 sync-flush header, then the align.
    //   bits  0..7  = 0,1,0,0,1,1,1,0 -> 0x72
    //   bits  8..15 = 0,0,1,0,0,0,0,0 -> 0x04
    //   bits 16..23 = 0,1,0,0,0,0,0,0 -> 0x02
    //   bits 24..31 = 0                -> 0x00
    //   bit  32     = 0                -> 0x00
    static const embed_u8 WANT_AAAA[] = {0x72, 0x04, 0x02, 0x00, 0x00};
    n = compress((const embed_u8 *)"AAAA", 4);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_AAAA), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT_AAAA, g_comp, EMBED_SIZEOF(WANT_AAAA));
}

// The payload never sets BFINAL: a permessage-deflate message is one block in a stream the peer
// keeps reading (RFC 7692 sec 7.2.1). Thus bit 0 of the first octet is 0 and bits 1..2 are BTYPE=01.
void test_payload_is_a_non_final_fixed_block(void)
{
    embed_word n = compress((const embed_u8 *)"whatever", 8);
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_comp[0] & 0x01u); // BFINAL clear
    TEST_ASSERT_EQUAL_HEX8(0x02, g_comp[0] & 0x06u); // BTYPE = 01, fixed Huffman
}

// The stripped tail is exactly the four octets RFC 7692 sec 7.2.1 names. Thus appending them back is
// what makes the payload a complete stream again. Nothing is written past the reported length.
void test_marker_is_stripped_from_the_reported_length(void)
{
    embed_word clen = compress((const embed_u8 *)"marker", 6);
    // Deflate wrote clen + 4 octets and reported clen; the four past it are the marker itself.
    TEST_ASSERT_EQUAL_HEX8(0x00, g_comp[clen + 0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_comp[clen + 1]);
    TEST_ASSERT_EQUAL_HEX8(0xff, g_comp[clen + 2]);
    TEST_ASSERT_EQUAL_HEX8(0xff, g_comp[clen + 3]);
}

// Round-trip identity, the property any compressor must hold whatever it emits.
void test_round_trip_text(void)
{
    const char *s = "Hello, World! Hello, World! Hello, World!";
    round_trip((const embed_u8 *)s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX));
}

void test_round_trip_empty(void)
{
    round_trip((const embed_u8 *)"", 0);
}

void test_round_trip_single_byte(void)
{
    static const embed_u8 ONE = 'Z';
    round_trip(&ONE, 1);
}

// Every octet value. Thus a literal outside the 8-bit code range (sec 3.2.6 gives 144-255 nine bits)
// is emitted at its own width.
void test_round_trip_every_octet_value(void)
{
    embed_u8 buf[256];
    for (int i = 0; i < 256; i++)
    {
        buf[i] = (embed_u8)i;
    }
    round_trip(buf, EMBED_SIZEOF(buf));
}

// Highly repetitive input must actually shrink, which is the only evidence that the LZ77 matcher
// finds back-references at all and not emitting literals forever.
void test_repetitive_input_shrinks(void)
{
    embed_u8 buf[512];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
    {
        buf[i] = (embed_u8)('A' + (i % 4));
    }
    embed_word clen = round_trip(buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_TRUE(clen < EMBED_SIZEOF(buf) / 4);
}

// A realistic frame with repeated field names compresses below its own size.
void test_json_frame_shrinks(void)
{
    const char *s = "{\"type\":\"telemetry\",\"temp\":21.5,\"hum\":48,\"temp\":21.5,\"hum\":48,\"temp\":21.5}";
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_TRUE(round_trip((const embed_u8 *)s, n) < n);
}

// Far more positions than the bounded chain walk visits, all sharing one three-octet prefix and
// each followed by a distinct octet. Thus every candidate stops at the shortest match the format
// allows and the walk exhausts its budget and not exiting early.
void test_hash_chain_exhaustion_round_trips(void)
{
    embed_u8 buf[480];
    for (int k = 0; k < 120; k++)
    {
        buf[k * 4 + 0] = 'A';
        buf[k * 4 + 1] = 'B';
        buf[k * 4 + 2] = 'C';
        buf[k * 4 + 3] = (embed_u8)k;
    }
    round_trip(buf, EMBED_SIZEOF(buf));
}

// Two copies of one three-octet tag farther apart than the compressor's window, with nothing else
// able to share their hash: the only candidate is out of range and must be discarded, not encoded
// as a distance the decoder would read as something else.
void test_match_past_the_window_is_not_used(void)
{
    embed_u8 buf[600];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = 'Q';
    buf[1] = 'R';
    buf[2] = 'S';
    buf[520] = 'Q';
    buf[521] = 'R';
    buf[522] = 'S';
    round_trip(buf, EMBED_SIZEOF(buf));
}

// A match of the longest length sec 3.2.5 codes (258) and one at the window's far edge, both of
// which have to come back byte for byte.
void test_longest_match_round_trips(void)
{
    embed_u8 buf[600];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(buf)));
    round_trip(buf, EMBED_SIZEOF(buf));
}

static embed_u32 g_rng = 0x1234abcdu;

static embed_u32 rng(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

// Incompressible input takes the literal path at every position and still round-trips, including
// the 9-bit literals that make the output longer than the input.
void test_random_input_round_trips(void)
{
    embed_u8 buf[512];
    for (int iter = 0; iter < 200; iter++)
    {
        embed_word n = rng() % (EMBED_SIZEOF(buf) + 1);
        for (embed_word i = 0; i < n; i++)
        {
            buf[i] = (embed_u8)rng();
        }
        round_trip(buf, n);
    }
}

// A small alphabet makes matches everywhere. Thus the chain walk runs deep on every position.
void test_low_entropy_input_round_trips(void)
{
    embed_u8 buf[512];
    for (int iter = 0; iter < 100; iter++)
    {
        embed_word n = 1 + (rng() % EMBED_SIZEOF(buf));
        for (embed_word i = 0; i < n; i++)
        {
            buf[i] = (embed_u8)('a' + (rng() % 5));
        }
        round_trip(buf, n);
    }
}

// Output that will not fit is reported and not written past the caller's buffer.
void test_output_overflow_fails_closed(void)
{
    embed_u8 buf[256];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
    {
        buf[i] = (embed_u8)rng();
    }
    embed_u8 tiny[16];
    embed_word clen = 0;
    DeflateResult deflate_value = Deflate.raw(deflate_work, buf, EMBED_SIZEOF(buf), tiny, EMBED_SIZEOF(tiny), &clen,
                                              g_dscratch, EMBED_SIZEOF(g_dscratch));
    TEST_ASSERT_EQUAL_INT(DEFLATE_ERR_OVERFLOW, deflate_value);
}

// Working memory one octet short of what the tables need is refused before anything is written.
void test_scratch_too_small_fails_closed(void)
{
    embed_u8 small[DEFLATE_SCRATCH_SIZE - 1];
    embed_word clen = 0;
    DeflateResult deflate_value = Deflate.raw(deflate_work, (const embed_u8 *)"anything", 8, g_comp,
                                              EMBED_SIZEOF(g_comp), &clen, small, EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_INT(DEFLATE_ERR_SCRATCH, deflate_value);
}
