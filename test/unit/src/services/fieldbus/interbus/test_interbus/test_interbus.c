// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the INTERBUS summation-frame codec (services/fieldbus/interbus/interbus.h).
//
// The FCS is CRC-16/CCITT-FALSE, cataloged by the CRC RevEng catalogue as CRC-16/IBM-3740:
//
// ```
//   width=16 poly=0x1021 init=0xffff refin=false refout=false xorout=0x0000
//   check=0x29b1 residue=0x0000
// ```
//
// test_published_check_value pins the catalogue's own check value, the CRC of the ASCII string
// "123456789". Thus a wrong polynomial, a wrong seed or an accidental reflection is caught by one
// assertion. The frame cases then lean on the published residue: with xorout 0 and the FCS
// appended big-endian, the CRC over a whole valid frame is zero, whatever the frame carries.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/interbus/interbus.h"

#include <unity.h>

static embed_u8 interbus_work[16]; // the borrow an entry takes; Interbus never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// CRC RevEng catalogue, CRC-16/IBM-3740: check=0x29b1 over the nine ASCII digits "123456789".
void test_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    InterbusV.fcs_args.bytes = CHECK;
    InterbusV.fcs_args.len = EMBED_SIZEOF(CHECK);
    Interbus.fcs(interbus_work);
    TEST_ASSERT_EQUAL_HEX16(0x29B1u, InterbusV.value);
    // init=0xffff, xorout=0x0000: an empty message leaves the seed untouched.
    InterbusV.fcs_args.bytes = CHECK;
    InterbusV.fcs_args.len = 0;
    Interbus.fcs(interbus_work);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, InterbusV.value);
}

// The loopback word that opens every summation frame, all ones so an open ring cannot spell it.
void test_loopback_word(void)
{
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, (embed_u16)PROTOCORE_INTERBUS_LOOPBACK);
}

// A frame is loopback(2) + device words(2 each, big-endian) + FCS(2), and the FCS covers the
// loopback and the words. Two device slices of one word each:
//
// ```
//   FF FF | 12 34 | 56 78 | FCS
// ```
void test_frame_layout(void)
{
    static const embed_u16 WORDS[2] = {0x1234, 0x5678};
    embed_u8 out[16];
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = out;
    InterbusV.build_args.cap = EMBED_SIZEOF(out);
    Interbus.build(interbus_work);
    embed_word n = InterbusV.n;
    TEST_ASSERT_EQUAL_size_t(8u, n); // 2 + 2*2 + 2

    static const embed_u8 HEAD[6] = {0xFF, 0xFF, 0x12, 0x34, 0x56, 0x78};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HEAD, out, EMBED_SIZEOF(HEAD));

    // The trailing FCS is the CRC of everything before it, big-endian.
    InterbusV.fcs_args.bytes = out;
    InterbusV.fcs_args.len = 6;
    Interbus.fcs(interbus_work);
    embed_u16 fcs = InterbusV.value;
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(fcs >> 8), out[6]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)fcs, out[7]);

    // residue=0x0000: the CRC over the frame including its own FCS folds to zero.
    InterbusV.fcs_args.bytes = out;
    InterbusV.fcs_args.len = n;
    Interbus.fcs(interbus_work);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, InterbusV.value);
}

// An empty ring is still a frame: loopback plus FCS, no device slices.
void test_zero_word_frame(void)
{
    embed_u8 out[16];
    InterbusV.build_args.words = EMBED_NULL;
    InterbusV.build_args.word_count = 0;
    InterbusV.build_args.out = out;
    InterbusV.build_args.cap = EMBED_SIZEOF(out);
    Interbus.build(interbus_work);
    embed_word n = InterbusV.n;
    TEST_ASSERT_EQUAL_size_t(4u, n);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, out[1]);
    InterbusV.fcs_args.bytes = out;
    InterbusV.fcs_args.len = n;
    Interbus.fcs(interbus_work);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, InterbusV.value);

    embed_u16 words[4];
    embed_word count = 99;
    InterbusV.parse_args.frame = out;
    InterbusV.parse_args.len = n;
    InterbusV.parse_args.out_words = words;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_TRUE(InterbusV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, count);
}

// Every word slice survives assembly then disassembly, in order and with its octets unswapped.
void test_round_trip(void)
{
    static const embed_u16 WORDS[6] = {0x0000, 0xFFFF, 0x00FF, 0xFF00, 0x8001, 0x1234};
    for (embed_word n = 0; n <= EMBED_SIZEOF(WORDS) / EMBED_SIZEOF(WORDS[0]); n++)
    {
        embed_u8 frame[32];
        InterbusV.build_args.words = n ? WORDS : EMBED_NULL;
        InterbusV.build_args.word_count = n;
        InterbusV.build_args.out = frame;
        InterbusV.build_args.cap = EMBED_SIZEOF(frame);
        Interbus.build(interbus_work);
        embed_word len = InterbusV.n;
        TEST_ASSERT_EQUAL_size_t(4u + n * 2u, len);

        embed_u16 got[8];
        embed_word count = 0;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
        InterbusV.parse_args.frame = frame;
        InterbusV.parse_args.len = len;
        InterbusV.parse_args.out_words = got;
        InterbusV.parse_args.max_words = 8;
        InterbusV.parse_args.out_count = &count;
        Interbus.parse(interbus_work);
        TEST_ASSERT_TRUE(InterbusV.ok);
        TEST_ASSERT_EQUAL_size_t(n, count);
        for (embed_word w = 0; w < n; w++)
        {
            TEST_ASSERT_EQUAL_HEX16(WORDS[w], got[w]);
        }
    }
}

// A single-bit change anywhere in the frame breaks the FCS. Thus the ring rejects it. This is the
// property a CRC-16 buys over a parity byte.
void test_single_bit_corruption_is_refused(void)
{
    static const embed_u16 WORDS[3] = {0x1111, 0x2222, 0x3333};
    embed_u8 frame[16];
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 3;
    InterbusV.build_args.out = frame;
    InterbusV.build_args.cap = EMBED_SIZEOF(frame);
    Interbus.build(interbus_work);
    embed_word len = InterbusV.n;

    for (embed_word i = 0; i < len; i++)
    {
        for (int bit = 0; bit < 8; bit += 3) // bits 0, 3, 6 of every octet
        {
            embed_u8 bad[16];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (len));
            bad[i] ^= (embed_u8)(1u << bit);
            embed_u16 got[4];
            embed_word count = 0;
            InterbusV.parse_args.frame = bad;
            InterbusV.parse_args.len = len;
            InterbusV.parse_args.out_words = got;
            InterbusV.parse_args.max_words = 4;
            InterbusV.parse_args.out_count = &count;
            Interbus.parse(interbus_work);
            TEST_ASSERT_FALSE(InterbusV.ok);
        }
    }
}

// A frame that does not open with the loopback word came from an open ring and is refused before
// its FCS is even considered.
void test_open_ring_is_refused(void)
{
    static const embed_u16 WORDS[1] = {0xABCD};
    embed_u8 frame[16];
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 1;
    InterbusV.build_args.out = frame;
    InterbusV.build_args.cap = EMBED_SIZEOF(frame);
    Interbus.build(interbus_work);
    embed_word len = InterbusV.n;

    embed_u16 got[4];
    embed_word count = 0;
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_TRUE(InterbusV.ok);

    frame[0] = 0x00; // loopback no longer all ones
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok);
}

// A word region that is not a whole number of 16-bit words, a frame shorter than loopback + FCS,
// and a word count the caller's buffer cannot hold are all refused.
void test_parse_refuses_malformed_lengths(void)
{
    embed_u8 frame[16];
    static const embed_u16 WORDS[2] = {0x1234, 0x5678};
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = frame;
    InterbusV.build_args.cap = EMBED_SIZEOF(frame);
    Interbus.build(interbus_work);
    embed_word len = InterbusV.n;
    TEST_ASSERT_EQUAL_size_t(8u, len);

    embed_u16 got[4];
    embed_word count = 0;
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = 7;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok); // odd word region
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = 3;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok); // shorter than loopback + FCS
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 1;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok); // 2 words, room for 1
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 2;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_TRUE(InterbusV.ok); // exactly enough room

    InterbusV.parse_args.frame = EMBED_NULL;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok);
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = EMBED_NULL;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = &count;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok);
    InterbusV.parse_args.frame = frame;
    InterbusV.parse_args.len = len;
    InterbusV.parse_args.out_words = got;
    InterbusV.parse_args.max_words = 4;
    InterbusV.parse_args.out_count = EMBED_NULL;
    Interbus.parse(interbus_work);
    TEST_ASSERT_FALSE(InterbusV.ok);
}

// A buffer that cannot hold the whole frame yields 0 and not a frame with no FCS.
void test_build_refuses_a_short_buffer(void)
{
    static const embed_u16 WORDS[2] = {0x1234, 0x5678};
    embed_u8 out[16];
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = out;
    InterbusV.build_args.cap = 7;
    Interbus.build(interbus_work);
    TEST_ASSERT_EQUAL_size_t(0u, InterbusV.n);
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = out;
    InterbusV.build_args.cap = 8;
    Interbus.build(interbus_work);
    TEST_ASSERT_EQUAL_size_t(8u, InterbusV.n);
    InterbusV.build_args.words = WORDS;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = EMBED_NULL;
    InterbusV.build_args.cap = EMBED_SIZEOF(out);
    Interbus.build(interbus_work);
    TEST_ASSERT_EQUAL_size_t(0u, InterbusV.n);
    InterbusV.build_args.words = EMBED_NULL;
    InterbusV.build_args.word_count = 2;
    InterbusV.build_args.out = out;
    InterbusV.build_args.cap = EMBED_SIZEOF(out);
    Interbus.build(interbus_work);
    TEST_ASSERT_EQUAL_size_t(0u, InterbusV.n);
}
