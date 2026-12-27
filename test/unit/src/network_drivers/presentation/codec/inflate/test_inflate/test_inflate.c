// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the RFC 1951 INFLATE core (network_drivers/presentation/codec/inflate/inflate.h).
//
// Each stream of test_rfc1951_hand_built_blocks comes from RFC 1951, bit by bit. Sec 3.2.3 has the block header, sec
// 3.2.4 the stored block, and sec 3.2.6 the fixed code table. Sec 3.2.5 has the length and distance codes, and sec
// 3.1.1 the bit order. The comment beside the octets shows each step. Thus no compressor made them.
//
// The octets of the dynamic Huffman block (sec 3.2.7) come from a reference encoder. The expected value is the text
// that the encoder got.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/inflate/inflate.h"

#include <unity.h>

static embed_u8 inflate_work[16]; // the borrow an entry takes; Inflate never reads it

static embed_u8 g_scratch[INFLATE_SCRATCH_SIZE];
static embed_u8 g_out[1024];

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_out)));
}

void tearDown(void)
{
}

static void expect_inflates_to(const embed_u8 *src, embed_word src_len, const char *exp, embed_word exp_len)
{
    embed_word out_len = 0;
    InflateV.raw_args.src = src;
    InflateV.raw_args.src_len = src_len;
    InflateV.raw_args.dst = g_out;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(g_out);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = g_scratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_scratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_OK, InflateV.value);
    TEST_ASSERT_EQUAL_size_t(exp_len, out_len);
    if (exp_len)
    {
        TEST_ASSERT_EQUAL_MEMORY(exp, g_out, exp_len);
    }
}

static void expect_malformed(const embed_u8 *src, embed_word src_len)
{
    embed_word out_len = 0;
    InflateV.raw_args.src = src;
    InflateV.raw_args.src_len = src_len;
    InflateV.raw_args.dst = g_out;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(g_out);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = g_scratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_scratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_ERR_MALFORMED, InflateV.value);
}

// The streams come from the tables of the RFC.
//
// STORED, sec 3.2.4: BFINAL=1 and BTYPE=00 give the first octet 0x01, then the align, then LEN
// little-endian and NLEN its ones complement, then the octets themselves. For "Hi": LEN = 0x0002,
// NLEN = 0xfffd. Thus 01 02 00 fd ff 48 69.
//
// FIXED LITERAL, sec 3.2.6: BFINAL=1, BTYPE=01 puts bits 0..2 at 1,1,0. 'A' is 65, and literals
// 0-143 take the 8-bit codes from 00110000 up. Thus the code of A is 00110000 + 65 = 01110001, with its most
// significant bit first, in bits 3..10. End-of-block is symbol 256, the 7-bit 0000000, in bits
// 11..17.
//   bits  0..7  = 1,1,0,0,1,1,1,0 -> 0x73
//   bits  8..15 = 0,0,1,0,0,0,0,0 -> 0x04
//   bits 16..17 plus the pad      -> 0x00
//
// FIXED BACK-REFERENCE, sec 3.2.5: the same literal 'A' comes first. Length 3 is code 257 with no extra bits, the
// 7-bit 0000001 in bits 11..17. Distance 1 is code 0 with no extra bits, the 5-bit 00000 in bits 18..22. End-of-block
// is in bits 23..29. The reference copies three octets from one back. Thus the output is "AAAA".
//   bits 16..23 = 0,1,0,0,0,0,0,0 -> 0x02
//
// EMPTY, sec 3.2.3 and sec 3.2.6: a final fixed block with end-of-block alone.
//   bits 0..2 header, bits 3..9 the 7-bit 0000000 -> 0x03 0x00
void test_rfc1951_hand_built_blocks(void)
{
    static const embed_u8 STORED_HI[] = {0x01, 0x02, 0x00, 0xfd, 0xff, 0x48, 0x69};
    expect_inflates_to(STORED_HI, EMBED_SIZEOF(STORED_HI), "Hi", 2);

    static const embed_u8 FIXED_A[] = {0x73, 0x04, 0x00};
    expect_inflates_to(FIXED_A, EMBED_SIZEOF(FIXED_A), "A", 1);

    // "AB": 'B' is 66. Thus its code is 00110000 + 66 = 01110010 in bits 11..18.
    //   bits  8..15 = 0,0,1,0,1,1,1,0 -> 0x74
    //   bits 16..23 = 0,1,0,0,0,0,0,0 -> 0x02
    static const embed_u8 FIXED_AB[] = {0x73, 0x74, 0x02, 0x00};
    expect_inflates_to(FIXED_AB, EMBED_SIZEOF(FIXED_AB), "AB", 2);

    static const embed_u8 FIXED_BACKREF[] = {0x73, 0x04, 0x02, 0x00};
    expect_inflates_to(FIXED_BACKREF, EMBED_SIZEOF(FIXED_BACKREF), "AAAA", 4);

    static const embed_u8 EMPTY[] = {0x03, 0x00};
    expect_inflates_to(EMPTY, EMBED_SIZEOF(EMPTY), EMBED_NULL, 0);
}

// RFC 7692 sec 7.2.2: a permessage-deflate payload has no final block, and the receiver adds 00 00 ff ff to it. The
// payload here is "Hi" in a fixed block with BFINAL 0. Thus its first octet is 0xf2. The empty stored block that the
// marker completes is behind it.
//
//   H = 72 -> 01111000 and i = 105 -> 10011001
//   bits  0..7  = 0,1,0,0,1,1,1,1 -> 0xf2
//   bits  8..15 = 0,0,0,1,0,0,1,1 -> 0xc8
//   bits 16..23 = 0,0,1,0,0,0,0,0 -> 0x04
//   bits 24..31 = the end-of-block tail and the stored header, all zero -> 0x00
void test_permessage_deflate_payload_with_the_marker(void)
{
    static const embed_u8 PAYLOAD[] = {0xf2, 0xc8, 0x04, 0x00};
    embed_u8 buf[16];

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (PAYLOAD), .bytes = (EMBED_SIZEOF(PAYLOAD)));
    buf[EMBED_SIZEOF(PAYLOAD) + 0] = 0x00;
    buf[EMBED_SIZEOF(PAYLOAD) + 1] = 0x00;
    buf[EMBED_SIZEOF(PAYLOAD) + 2] = 0xff;
    buf[EMBED_SIZEOF(PAYLOAD) + 3] = 0xff;

    expect_inflates_to(buf, EMBED_SIZEOF(PAYLOAD) + 4, "Hi", 2);
}

// The text that the reference encoder got for the dynamic Huffman block below.
static const char DYN_TEXT[] = "the quick brown fox jumps over the lazy dog. "
                               "pack my box with five dozen liquor jugs. "
                               "how vexingly quick daft zebras jump!";

// One dynamic Huffman block (sec 3.2.7) with BFINAL 1 and BTYPE 10. The HLIT, HDIST and HCLEN counts and the code
// lengths come first, and then the data. A reference encoder made these octets from DYN_TEXT.
static const embed_u8 DYN_BLOCK[] = {
    0x2d, 0x8d, 0xdb, 0x11, 0xc3, 0x20, 0x0c, 0x04, 0x5b, 0xb9, 0x34, 0xe0, 0x9e, 0x20, 0x16, 0xa0, 0x04, 0x23, 0x9b,
    0xa7, 0xa1, 0xfa, 0x68, 0x3c, 0xf9, 0xde, 0xbd, 0xbd, 0x1a, 0x08, 0x57, 0xe3, 0xf7, 0x17, 0x36, 0xcb, 0x48, 0x70,
    0x72, 0xe3, 0xd3, 0x8e, 0xb3, 0x40, 0x3a, 0x65, 0x54, 0xc5, 0xd1, 0xac, 0x89, 0x5d, 0xfc, 0x86, 0xd3, 0xa8, 0x77,
    0x4c, 0x58, 0x95, 0x06, 0xd7, 0x00, 0xc7, 0x9d, 0x14, 0x2d, 0x4a, 0x88, 0x7c, 0x35, 0xc9, 0xba, 0xf5, 0x65, 0x43,
    0x90, 0x81, 0x4e, 0x37, 0x27, 0x1f, 0xe7, 0x3f, 0xbf, 0x1b, 0x57, 0xb1, 0xc8, 0x66, 0x53, 0x9e, 0x83, 0xd7, 0x0f};

void test_dynamic_huffman_block(void)
{
    // sec 3.2.3: BTYPE = 10 is the dynamic form.
    TEST_ASSERT_EQUAL_HEX8(0x04, DYN_BLOCK[0] & 0x06u);
    expect_inflates_to(DYN_BLOCK, EMBED_SIZEOF(DYN_BLOCK), DYN_TEXT, EMBED_SIZEOF(DYN_TEXT) - 1);
}

// sec 3.2.3 reserves BTYPE 11. Thus a block with that type is an error.
void test_reserved_block_type_is_refused(void)
{
    static const embed_u8 RESERVED[] = {0x06}; // BFINAL=0, BTYPE=11
    expect_malformed(RESERVED, EMBED_SIZEOF(RESERVED));
}

// sec 3.2.4: NLEN is the ones complement of LEN. The decoder copies no octet of a stored block where they disagree.
void test_stored_block_nlen_must_be_the_complement(void)
{
    static const embed_u8 BAD_NLEN[] = {0x01, 0x02, 0x00, 0xfd, 0xfe, 0x48, 0x69};
    expect_malformed(BAD_NLEN, EMBED_SIZEOF(BAD_NLEN));

    // A stored block whose LEN claims more octets than the input holds.
    static const embed_u8 SHORT_STORED[] = {0x01, 0x0a, 0x00, 0xf5, 0xff, 0x41};
    expect_malformed(SHORT_STORED, EMBED_SIZEOF(SHORT_STORED));

    // A stored block that ends before its own LEN/NLEN.
    static const embed_u8 NO_LEN[] = {0x01};
    expect_malformed(NO_LEN, EMBED_SIZEOF(NO_LEN));
}

// sec 3.2.6: "Literal/length values 286-287 will never actually occur in the compressed data". The same is true for
// distance codes 30 and 31. A stream with one of them is malformed.
void test_symbols_that_never_occur_are_refused(void)
{
    // Symbol 286 is 280 + 6. Thus its 8-bit code is 11000000 + 6 = 11000110 in bits 3..10.
    //   bits 0..7 = 1,1,0,1,1,0,0,0 -> 0x1b
    //   bits 8..10 = 1,1,0          -> 0x03
    static const embed_u8 LITLEN_286[] = {0x1b, 0x03};
    expect_malformed(LITLEN_286, EMBED_SIZEOF(LITLEN_286));

    // Length code 257 (the 7-bit 0000001) then distance code 30 (the 5-bit 11110).
    //   bits 0..7  = 1,1,0,0,0,0,0,0 -> 0x03
    //   bits 8..15 = 0,1,1,1,1,1,0,0 -> 0x3e
    static const embed_u8 DIST_30[] = {0x03, 0x3e};
    expect_malformed(DIST_30, EMBED_SIZEOF(DIST_30));
}

// sec 3.2.5: the output is the window of a distance. Thus a reference to a place before its start is an error.
void test_distance_before_the_start_of_output_is_refused(void)
{
    // Length code 257 then distance code 1 (distance 2), with nothing produced yet.
    //   bits 0..7  = 1,1,0,0,0,0,0,0 -> 0x03
    //   bits 8..15 = 0,1,0,0,0,0,1,0 -> 0x42
    static const embed_u8 TOO_FAR[] = {0x03, 0x42};
    expect_malformed(TOO_FAR, EMBED_SIZEOF(TOO_FAR));
}

// A final block with no end-of-block symbol is an incomplete stream.
void test_truncated_stream_is_refused(void)
{
    static const embed_u8 FIXED_BACKREF[] = {0x73, 0x04, 0x02, 0x00};
    expect_malformed(FIXED_BACKREF, 2);
    expect_malformed(DYN_BLOCK, EMBED_SIZEOF(DYN_BLOCK) / 2);

    // A dynamic block header cut off inside its HLIT/HDIST/HCLEN counts.
    static const embed_u8 DYN_HDR[] = {0x05};
    expect_malformed(DYN_HDR, EMBED_SIZEOF(DYN_HDR));
}

// The output buffer is the window. The decoder gives an error for a message that is larger than the buffer.
void test_output_overflow_fails_closed(void)
{
    static const embed_u8 FIXED_BACKREF[] = {0x73, 0x04, 0x02, 0x00};
    embed_u8 tiny[2];
    embed_word out_len = 0;
    InflateV.raw_args.src = FIXED_BACKREF;
    InflateV.raw_args.src_len = EMBED_SIZEOF(FIXED_BACKREF);
    InflateV.raw_args.dst = tiny;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(tiny);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = g_scratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_scratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_ERR_OVERFLOW, InflateV.value);

    // A stored block whose octets do not fit either.
    static const embed_u8 STORED_HI[] = {0x01, 0x02, 0x00, 0xfd, 0xff, 0x48, 0x69};
    embed_u8 one[1];
    InflateV.raw_args.src = STORED_HI;
    InflateV.raw_args.src_len = EMBED_SIZEOF(STORED_HI);
    InflateV.raw_args.dst = one;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(one);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = g_scratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_scratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_ERR_OVERFLOW, InflateV.value);
}

// With one octet less than the Huffman tables need, the decoder gives INFLATE_ERR_SCRATCH and reads no input.
void test_scratch_too_small_fails_closed(void)
{
    static const embed_u8 FIXED_A[] = {0x73, 0x04, 0x00};
    embed_u8 small[INFLATE_SCRATCH_SIZE - 1];
    embed_word out_len = 0;
    InflateV.raw_args.src = FIXED_A;
    InflateV.raw_args.src_len = EMBED_SIZEOF(FIXED_A);
    InflateV.raw_args.dst = g_out;
    InflateV.raw_args.dst_cap = EMBED_SIZEOF(g_out);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = small;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(small);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_ERR_SCRATCH, InflateV.value);
}

// Two blocks back to back in one stream: sec 3.2.3 lets a stream carry any number, and only the last
// sets BFINAL. A stored block followed by a final fixed block must concatenate.
void test_two_blocks_concatenate(void)
{
    // Non-final stored "Hi" (BFINAL=0 so the first octet is 0x00), then the final fixed "A".
    static const embed_u8 TWO[] = {0x00, 0x02, 0x00, 0xfd, 0xff, 0x48, 0x69, 0x73, 0x04, 0x00};
    expect_inflates_to(TWO, EMBED_SIZEOF(TWO), "HiA", 3);
}

/** @brief The longest stream that a case builds, in octets. */
#define STREAM_CAP 32u

/** @brief The code length codes that dyn_begin sends (RFC 1951 sec 3.2.7): the order puts symbol 1 at place 17. */
#define DYN_CODE_LENGTHS 18u

/** @brief The longest run of zero lengths that one symbol 18 gives (RFC 1951 sec 3.2.7). */
#define DYN_ZERO_RUN_MAX 138u

/** @brief The shortest run of zero lengths that one symbol 18 gives (RFC 1951 sec 3.2.7). */
#define DYN_ZERO_RUN_MIN 11u

static embed_u8 s_stream[STREAM_CAP];
static embed_word s_stream_bits;

// One bit behind the others. RFC 1951 sec 3.1.1: the first bit of an octet is its least significant one.
static void put_bit(unsigned bit)
{
    TEST_ASSERT_TRUE(s_stream_bits < STREAM_CAP * 8u);
    // Explicit cast keeps the one bit in its octet
    s_stream[s_stream_bits / 8u] |= (embed_u8)((bit & 1u) << (s_stream_bits % 8u));
    s_stream_bits++;
}

// The @p count bits of @p value, the least significant first, as each field but a Huffman code goes.
static void put_field(unsigned value, unsigned count)
{
    for (unsigned i = 0u; i < count; i++)
    {
        put_bit(value >> i);
    }
}

// The Huffman code @p code of @p count bits, the most significant first.
static void put_code(unsigned code, unsigned count)
{
    for (unsigned i = count; i > 0u; i--)
    {
        put_bit(code >> (i - 1u));
    }
}

// Starts a stream with the header of its one block. RFC 1951 sec 3.2.3: BFINAL is 1.
static void stream_begin(unsigned type)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_stream, .bytes = EMBED_SIZEOF(s_stream), .val = 0u);
    s_stream_bits = 0u;
    put_field(1u, 1u);
    put_field(type, 2u);
}

// The stream is malformed.
static void expect_stream_malformed(void)
{
    expect_malformed(s_stream, (s_stream_bits + 7u) / 8u);
}

// Starts a dynamic block of @p literals literal and length codes and @p distances distance codes. Its code length code
// has 5 symbols. Symbols 0, 1 and 2 have the codes 00, 01 and 10. Symbols 16 and 18 have the codes 110 and 111.
static void dyn_begin(unsigned literals, unsigned distances)
{
    static const embed_u8 lengths[DYN_CODE_LENGTHS] = {3u, 0u, 3u, 2u, 0u, 0u, 0u, 0u, 0u,
                                                       0u, 0u, 0u, 0u, 0u, 0u, 2u, 0u, 2u};
    stream_begin(2u);
    put_field(literals - 257u, 5u);
    put_field(distances - 1u, 5u);
    put_field(DYN_CODE_LENGTHS - 4u, 4u);
    for (unsigned i = 0u; i < DYN_CODE_LENGTHS; i++)
    {
        put_field(lengths[i], 3u);
    }
}

// One code length of 0, 1 or 2 in a block of dyn_begin.
static void dyn_length(unsigned length)
{
    put_code(length, 2u);
}

// @p count code lengths of zero in a block of dyn_begin. The count is DYN_ZERO_RUN_MIN or more.
static void dyn_zeros(unsigned count)
{
    while (count != 0u)
    {
        unsigned run = count < DYN_ZERO_RUN_MAX ? count : DYN_ZERO_RUN_MAX;
        if (count > run && count - run < DYN_ZERO_RUN_MIN)
        {
            run -= DYN_ZERO_RUN_MIN;
        }
        put_code(7u, 3u);
        put_field(run - DYN_ZERO_RUN_MIN, 7u);
        count -= run;
    }
}

// RFC 1951 sec 3.2.7: a block has 286 literal and length codes at most. Sec 3.2.6 has 30 distance codes.
void test_too_many_codes_are_refused(void)
{
    stream_begin(2u);
    put_field(31u, 5u);
    put_field(0u, 9u);
    expect_stream_malformed();

    stream_begin(2u);
    put_field(0u, 5u);
    put_field(31u, 5u);
    put_field(0u, 4u);
    expect_stream_malformed();
}

// RFC 1951 sec 3.2.7: each code length of the code length code is 0. Thus no code gives the lengths of the block.
void test_an_empty_code_length_code_is_refused(void)
{
    stream_begin(2u);
    put_field(0u, 14u);
    put_field(0u, 4u * 3u);
    put_field(0u, 16u);
    expect_stream_malformed();
}

// The input ends inside the code lengths of the code length code, inside the code lengths, and inside a repeat count.
void test_a_cut_dynamic_header_is_refused(void)
{
    stream_begin(2u);
    put_field(0u, 10u);
    put_field(15u, 4u);
    expect_stream_malformed();

    dyn_begin(257u, 1u);
    expect_stream_malformed();

    // The header takes 71 bits, and the code of symbol 18 ends at bit 74. The 10 octets then have 6 of its 7 count
    // bits.
    dyn_begin(257u, 1u);
    put_code(7u, 3u);
    expect_stream_malformed();
}

// RFC 1951 sec 3.2.7: symbol 16 repeats the length before it, and no run goes past the end of the lengths. The code
// length code itself is a complete code.
void test_a_wrong_code_length_is_refused(void)
{
    // One code of 1 bit alone leaves a part of the code space with no symbol.
    stream_begin(2u);
    put_field(0u, 14u);
    put_field(1u, 3u);
    put_field(0u, 9u);
    expect_stream_malformed();

    dyn_begin(257u, 1u);
    put_code(6u, 3u);
    put_field(0u, 2u);
    expect_stream_malformed();

    dyn_begin(257u, 1u);
    dyn_zeros(DYN_ZERO_RUN_MAX * 2u);
    expect_stream_malformed();
}

// RFC 1951 sec 3.2.7: each block has a code for symbol 256, its end.
void test_a_block_with_no_end_code_is_refused(void)
{
    dyn_begin(257u, 1u);
    dyn_zeros(258u);
    expect_stream_malformed();
}

// RFC 1951 sec 3.2.2: the lengths of a code fill the code space. More codes than the space has are an error. Fewer are
// an error too, but for one code of one bit.
void test_a_code_that_does_not_fill_its_space_is_refused(void)
{
    // Three literal codes of one bit
    dyn_begin(257u, 1u);
    dyn_length(1u);
    dyn_length(1u);
    dyn_zeros(254u);
    dyn_length(1u);
    dyn_length(0u);
    expect_stream_malformed();

    // One literal code of two bits, and the end code of one bit
    dyn_begin(257u, 1u);
    dyn_length(2u);
    dyn_zeros(255u);
    dyn_length(1u);
    dyn_length(0u);
    expect_stream_malformed();

    // Three distance codes of one bit
    dyn_begin(257u, 3u);
    dyn_zeros(256u);
    dyn_length(1u);
    dyn_length(1u);
    dyn_length(1u);
    dyn_length(1u);
    expect_stream_malformed();

    // One distance code of two bits
    dyn_begin(257u, 1u);
    dyn_zeros(256u);
    dyn_length(1u);
    dyn_length(2u);
    expect_stream_malformed();
}

// RFC 1951 sec 3.2.7: a block with one distance code has a code length of one for it, and one unused code. The unused
// code is an error in the data.
void test_one_code_of_one_bit(void)
{
    // The end code alone, as the bit 0
    dyn_begin(257u, 1u);
    dyn_zeros(256u);
    dyn_length(1u);
    dyn_length(1u);
    put_code(0u, 1u);
    expect_inflates_to(s_stream, (s_stream_bits + 7u) / 8u, EMBED_NULL, 0u);

    // Symbol 257, a length of 3, as the bit 1. The unused distance code is the bit 1 behind it.
    dyn_begin(258u, 1u);
    dyn_zeros(256u);
    dyn_length(1u);
    dyn_length(1u);
    dyn_length(1u);
    put_code(1u, 1u);
    put_code(1u, 1u);
    put_field(0u, 16u);
    expect_stream_malformed();
}

// The input ends inside the extra bits of a length and of a distance (RFC 1951 sec 3.2.5).
void test_cut_extra_bits_are_refused(void)
{
    // Literal 144 has 9 bits and length symbol 281 has 8. The third octet then has 4 bits for 5 extra bits.
    stream_begin(1u);
    put_code(0x190u, 9u);
    put_code(0xC1u, 8u);
    expect_stream_malformed();

    // Length symbol 257 has 7 bits and distance symbol 29 has 5. The second octet then has 1 bit for 13 extra bits.
    stream_begin(1u);
    put_code(1u, 7u);
    put_code(29u, 5u);
    expect_stream_malformed();
}

// The third block with BFINAL 0 ends at bit 30. The last two bits of the input are no block header.
void test_a_cut_block_header_is_refused(void)
{
    stream_begin(1u);
    s_stream[0] = 0u;
    s_stream_bits = 0u;
    for (unsigned block = 0u; block < 3u; block++)
    {
        put_field(0u, 1u);
        put_field(1u, 2u);
        put_code(0u, 7u);
    }
    expect_stream_malformed();
}

// A literal that finds the output full ends the call with INFLATE_ERR_OVERFLOW.
void test_a_literal_past_the_output_is_refused(void)
{
    static const embed_u8 fixed_ab[] = {0x73, 0x74, 0x02, 0x00};
    embed_word out_len = 0u;
    InflateV.raw_args.src = fixed_ab;
    InflateV.raw_args.src_len = EMBED_SIZEOF(fixed_ab);
    InflateV.raw_args.dst = g_out;
    InflateV.raw_args.dst_cap = 1u;
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = g_scratch;
    InflateV.raw_args.scratch_len = EMBED_SIZEOF(g_scratch);
    Inflate.raw(inflate_work);
    TEST_ASSERT_EQUAL_INT(INFLATE_ERR_OVERFLOW, InflateV.value);
    TEST_ASSERT_EQUAL_HEX8('A', g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[1]);
}
