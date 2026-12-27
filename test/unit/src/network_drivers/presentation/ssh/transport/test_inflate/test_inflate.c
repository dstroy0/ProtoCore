// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// transport/inflate.c (RFC 1950, RFC 1951, RFC 4253 sec 6.2) is the decompressor half of the
// zlib@openssh.com stream. These tests check what it gives back and what it refuses. They also
// check the window that it resolves back references out of.

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/inflate/inflate.h"
#include "network_drivers/presentation/ssh/transport/zlib/zlib.h"
#include <unity.h>

static embed_u8 inflate_work[16]; // the borrow an entry takes; SshInflater never reads it

static embed_u8 zlib_work[16]; // the borrow an entry takes; Zlib never reads it

#if PROTOCORE_ENABLE_SSH_ZLIB

static embed_u8 s_work[SSH_ZLIB_WORK_SIZE];
static embed_u16 s_head[SSH_ZLIB_HASH_SIZE];
static embed_u16 s_prev[SSH_ZLIB_WORK_SIZE];
static embed_u16 s_ll_code[288];
static embed_u8 s_ll_len[288];
static embed_u16 s_d_code[30];
static embed_u8 s_d_len[30];
static embed_u8 s_window[SSH_INFLATE_WINDOW];
static SshDeflate s_def;
static SshInflate s_inf;

// One packet through the compressor.
static embed_word compress_one(const embed_u8 *src, embed_word len, embed_u8 *dst, embed_word cap)
{
    embed_word out = 0;
    int zlib_n = Zlib.packet(zlib_work, &s_def, src, len, dst, cap, &out);
    TEST_ASSERT_EQUAL_INT(0, zlib_n);
    return out;
}

// And back through the decompressor.
static embed_word expand_one(const embed_u8 *src, embed_word len, embed_u8 *dst, embed_word cap)
{
    embed_word out = 0;
    SshInflaterV.packet_args.z = &s_inf;
    SshInflaterV.packet_args.src = src;
    SshInflaterV.packet_args.src_len = len;
    SshInflaterV.packet_args.dst = dst;
    SshInflaterV.packet_args.dst_cap = cap;
    SshInflaterV.packet_args.out_len = &out;
    SshInflater.packet(inflate_work);
    TEST_ASSERT_EQUAL_INT(0, SshInflaterV.n);
    return out;
}

void setUp(void)
{

    Zlib.init(zlib_work, &s_def, s_work, s_head, s_prev, s_ll_code, s_ll_len, s_d_code, s_d_len);
    SshInflaterV.init_args.z = &s_inf;
    SshInflaterV.init_args.window = s_window;
    SshInflater.init(inflate_work);
}
void tearDown(void)
{
}

static void test_sec6_2_one_packet_round_trips(void)
{
    const embed_u8 msg[] = "SSH_MSG_CHANNEL_DATA and a little payload behind it";
    embed_u8 comp[1024], back[1024];
    const embed_word cn = compress_one(msg, EMBED_SIZEOF(msg) - 1, comp, EMBED_SIZEOF(comp));
    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));

    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(msg) - 1, bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(msg, back, EMBED_SIZEOF(msg) - 1);
}

// The decompressor takes each packet on its own, in order, against the running stream.
static void test_sec6_2_successive_packets_round_trip_in_order(void)
{
    static const char *msgs[] = {"first packet", "second packet, a bit longer", "third",
                                 "fourth packet repeating first packet"};
    for (int k = 0; k < 4; k++)
    {
        const embed_u8 *src = (const embed_u8 *)msgs[k];
        embed_word len = 0;
        while (src[len] != '\0')
        {
            len++;
        }
        embed_u8 comp[1024], back[1024];
        const embed_word cn = compress_one(src, len, comp, EMBED_SIZEOF(comp));
        const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(len, bn);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(src, back, len);
    }
}

// The decompressor's window has to carry the same history, or the second packet's back-references
// resolve to nothing.
static void test_sec6_2_decompressor_history_resolves_back_references(void)
{
    static const embed_u8 msg[] = "a string long enough to be worth a back reference, twice over now";
    const embed_word len = EMBED_SIZEOF(msg) - 1;

    embed_u8 c1[1024], c2[1024], b1[1024], b2[1024];
    const embed_word n1 = compress_one(msg, len, c1, EMBED_SIZEOF(c1));
    const embed_word n2 = compress_one(msg, len, c2, EMBED_SIZEOF(c2));
    const embed_word r1 = expand_one(c1, n1, b1, EMBED_SIZEOF(b1));
    const embed_word r2 = expand_one(c2, n2, b2, EMBED_SIZEOF(b2));

    TEST_ASSERT_EQUAL_size_t(len, r1);
    TEST_ASSERT_EQUAL_size_t(len, r2);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(msg, b1, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(msg, b2, len); // the repeat came out of the window
}

// "The compression context is initialized after each key exchange." A re-initialized pair starts a
// fresh stream with its header, and keeps none of the old history.
static void test_sec6_2_re_initialization_starts_a_fresh_stream(void)
{
    const embed_u8 msg[] = "payload that will be sent either side of a key exchange";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 comp[1024], back[1024];

    (void)compress_one(msg, len, comp, EMBED_SIZEOF(comp));

    // Both ends re-initialize, as a key exchange makes them.
    Zlib.init(zlib_work, &s_def, s_work, s_head, s_prev, s_ll_code, s_ll_len, s_d_code, s_d_len);
    SshInflaterV.init_args.z = &s_inf;
    SshInflaterV.init_args.window = s_window;
    SshInflater.init(inflate_work);

    const embed_word cn = compress_one(msg, len, comp, EMBED_SIZEOF(comp));
    TEST_ASSERT_EQUAL_UINT8(8u, comp[0] & 0x0Fu); // the RFC 1950 header opens the new stream
    const embed_u16 hdr = (embed_u16)(((embed_u16)comp[0] << 8) | comp[1]);
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)(hdr % 31u));

    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(len, bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(msg, back, len);
}

// An empty payload is a whole packet: the flush block still has to come out and go back in.
static void test_empty_payload_round_trips(void)
{
    embed_u8 comp[64], back[64];
    const embed_word cn = compress_one((const embed_u8 *)"", 0, comp, EMBED_SIZEOF(comp));
    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(0u, bn);
}

// Incompressible bytes must still survive the trip, whatever they cost.
static void test_incompressible_payload_round_trips(void)
{
    embed_u8 src[256];
    for (embed_word k = 0; k < EMBED_SIZEOF(src); k++)
    {
        src[k] = (embed_u8)((k * 37u + 11u) & 0xFFu); // no repeats to match
    }
    embed_u8 comp[2048], back[2048];
    const embed_word cn = compress_one(src, EMBED_SIZEOF(src), comp, EMBED_SIZEOF(comp));
    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(src), bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, back, EMBED_SIZEOF(src));
}

// Every byte value has to survive. The NUL that a string-shaped test would stop at is one of them.
static void test_all_byte_values_round_trip(void)
{
    embed_u8 src[256];
    for (embed_word k = 0; k < EMBED_SIZEOF(src); k++)
    {
        src[k] = (embed_u8)k;
    }
    embed_u8 comp[2048], back[2048];
    const embed_word cn = compress_one(src, EMBED_SIZEOF(src), comp, EMBED_SIZEOF(comp));
    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(src), bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, back, EMBED_SIZEOF(src));
}

// The decompressor refuses bytes that are not a zlib stream, and decodes none of them into the
// buffer of the caller.
static void test_garbage_input_is_refused(void)
{
    embed_u8 junk[32];
    for (embed_word k = 0; k < EMBED_SIZEOF(junk); k++)
    {
        junk[k] = (embed_u8)(0xA5u ^ k);
    }
    embed_u8 back[256];
    embed_word out = 0;
    SshInflaterV.packet_args.z = &s_inf;
    SshInflaterV.packet_args.src = junk;
    SshInflaterV.packet_args.src_len = EMBED_SIZEOF(junk);
    SshInflaterV.packet_args.dst = back;
    SshInflaterV.packet_args.dst_cap = EMBED_SIZEOF(back);
    SshInflaterV.packet_args.out_len = &out;
    SshInflater.packet(inflate_work);
    TEST_ASSERT_NOT_EQUAL(0, SshInflaterV.n);
}

// A DEFLATE stream that a test builds one bit at a time, after the RFC 1950 header 0x78 0x9C.
static embed_u8 s_stream[256];
static embed_word s_bits;
static embed_u8 s_out[1024];
static embed_word s_out_len;

static void stream_begin(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_stream, .val = 0, .bytes = EMBED_SIZEOF(s_stream));
    s_stream[0] = 0x78u;
    s_stream[1] = 0x9Cu;
    s_bits = 16u;
}

// RFC 1951 sec 3.1.1: the stream packs each field from its least significant bit.
static void put_bits(embed_u32 value, int count)
{
    for (int k = 0; k < count; k++)
    {
        if ((value >> k) & 1u)
        {
            s_stream[s_bits >> 3] |= (embed_u8)(1u << (s_bits & 7u));
        }
        s_bits++;
    }
}

// RFC 1951 sec 3.1.1: the stream packs each Huffman code from its most significant bit.
static void put_code(embed_u32 code, int length)
{
    for (int k = length - 1; k >= 0; k--)
    {
        put_bits((code >> k) & 1u, 1);
    }
}

// RFC 1951 sec 3.2.6: the code of @p symbol in the fixed literal and length code.
static void put_fixed(embed_u32 symbol)
{
    if (symbol < 144u)
    {
        put_code(0x30u + symbol, 8);
    }
    else if (symbol < 256u)
    {
        put_code(0x190u + symbol - 144u, 9);
    }
    else if (symbol < 280u)
    {
        put_code(symbol - 256u, 7);
    }
    else
    {
        put_code(0xC0u + symbol - 280u, 8);
    }
}

// RFC 1951 sec 3.2.3: the three bits that open a block.
static void put_block_header(embed_u32 type)
{
    put_bits(1u, 1);
    put_bits(type, 2);
}

// A whole fixed block of 9-bit literals. After it, @p tail more bits end the stream on an octet.
static void put_fixed_filler(embed_word tail)
{
    put_block_header(1u);
    const embed_word count = (8u - ((s_bits + 7u + tail) % 8u)) % 8u;
    for (embed_word k = 0u; k < count; k++)
    {
        put_fixed(200u);
    }
    put_fixed(256u);
}

// The code-length code of the dynamic blocks: the symbols 0 to 4 and 16 to 18, each of 3 bits. Thus the code is
// complete.
static const embed_u8 CL_LENGTH[19] = {3, 3, 3, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 3, 3};
static const embed_u8 CL_CODE[19] = {0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 6, 7};

static void put_cl(embed_u32 symbol)
{
    put_code(CL_CODE[symbol], 3);
}

// RFC 1951 sec 3.2.7: a dynamic block header with @p nlen literal and length codes, @p ndist distance codes, and the
// code-length code above.
static void put_dynamic_header(embed_u32 nlen, embed_u32 ndist)
{
    static const embed_u8 ORDER[18] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1};
    put_block_header(2u);
    put_bits(nlen - 257u, 5);
    put_bits(ndist - 1u, 5);
    put_bits(14u, 4);
    for (embed_word k = 0u; k < EMBED_SIZEOF(ORDER); k++)
    {
        put_bits(CL_LENGTH[ORDER[k]], 3);
    }
}

// @p count code lengths of 0, as the repeat codes 18 and 17 write them.
static void put_zero_lengths(embed_u32 count)
{
    while (count >= 11u)
    {
        const embed_u32 run = (count > 138u) ? 138u : count;
        put_cl(18u);
        put_bits(run - 11u, 7);
        count -= run;
    }
    if (count >= 3u)
    {
        put_cl(17u);
        put_bits(count - 3u, 3);
        count = 0u;
    }
    for (; count > 0u; count--)
    {
        put_cl(0u);
    }
}

// The packet @p src through the decompressor into s_out, with room for @p cap octets.
static int inflate_bytes(const embed_u8 *src, embed_word len, embed_word cap)
{
    s_out_len = 0u;
    SshInflaterV.packet_args.z = &s_inf;
    SshInflaterV.packet_args.src = src;
    SshInflaterV.packet_args.src_len = len;
    SshInflaterV.packet_args.dst = s_out;
    SshInflaterV.packet_args.dst_cap = cap;
    SshInflaterV.packet_args.out_len = &s_out_len;
    SshInflater.packet(inflate_work);
    return SshInflaterV.n;
}

static int inflate_stream(embed_word cap)
{
    return inflate_bytes(s_stream, (s_bits + 7u) / 8u, cap);
}

// The stream with three octets of 0 after it. Thus a decode that reads 15 bits past the code ends inside the stream.
static int inflate_padded(void)
{
    s_bits += 24u;
    return inflate_stream(EMBED_SIZEOF(s_out));
}

// RFC 1950 sec 2.2: the decompressor refuses a header with a bad check and a header with a preset dictionary. It
// refuses a call with no state, with no source for its octets, or with no place for its count.
static void test_each_bad_header_and_call_is_refused(void)
{
    static const embed_u8 BAD_CHECK[3] = {0x78u, 0x9Du, 0x03u};
    static const embed_u8 DICTIONARY[3] = {0x78u, 0xBBu, 0x03u};
    TEST_ASSERT_NOT_EQUAL(0, inflate_bytes(BAD_CHECK, EMBED_SIZEOF(BAD_CHECK), EMBED_SIZEOF(s_out)));
    SshInflater.init(inflate_work);
    TEST_ASSERT_NOT_EQUAL(0, inflate_bytes(DICTIONARY, EMBED_SIZEOF(DICTIONARY), EMBED_SIZEOF(s_out)));

    SshInflater.init(inflate_work);
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(EMBED_NULL, 0u, EMBED_SIZEOF(s_out)));
    TEST_ASSERT_NOT_EQUAL(0, inflate_bytes(EMBED_NULL, 1u, EMBED_SIZEOF(s_out)));
    SshInflaterV.packet_args.z = EMBED_NULL;
    SshInflaterV.packet_args.src_len = 0u;
    SshInflater.packet(inflate_work);
    TEST_ASSERT_NOT_EQUAL(0, SshInflaterV.n);
    SshInflaterV.packet_args.z = &s_inf;
    SshInflaterV.packet_args.out_len = EMBED_NULL;
    SshInflater.packet(inflate_work);
    TEST_ASSERT_NOT_EQUAL(0, SshInflaterV.n);
}

// RFC 4253 sec 6.2: a header split across two packets waits in the carry, and the second packet decodes.
static void test_sec6_2_a_split_header_waits_for_the_next_packet(void)
{
    stream_begin();
    put_block_header(1u);
    put_fixed('a');
    put_fixed(256u);
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(s_stream, 1u, EMBED_SIZEOF(s_out)));
    TEST_ASSERT_EQUAL_UINT(0u, s_out_len);
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(s_stream + 1, (s_bits + 7u) / 8u - 1u, EMBED_SIZEOF(s_out)));
    TEST_ASSERT_EQUAL_UINT(1u, s_out_len);
    TEST_ASSERT_EQUAL_UINT8('a', s_out[0]);
}

// RFC 1951 sec 3.2.3 to sec 3.2.6: the decompressor refuses a reserved block type and a stored length that its
// complement does not match. It also refuses the length codes 286 and 287, the distance codes 30 and 31, and a
// distance past the history.
static void test_rfc1951_each_bad_fixed_or_stored_block_is_refused(void)
{
    stream_begin();
    put_block_header(3u);
    TEST_ASSERT_NOT_EQUAL(0, inflate_padded());

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(0u);
    s_bits = 24u;
    put_bits(5u, 16);
    put_bits(5u, 16);
    TEST_ASSERT_NOT_EQUAL(0, inflate_padded());

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(1u);
    put_fixed(286u);
    TEST_ASSERT_NOT_EQUAL(0, inflate_padded());

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(1u);
    put_fixed('a');
    put_fixed(257u);
    put_code(30u, 5);
    TEST_ASSERT_NOT_EQUAL(0, inflate_padded());

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(1u);
    put_fixed(257u);
    put_code(0u, 5);
    TEST_ASSERT_NOT_EQUAL(0, inflate_padded());
}

// The decompressor refuses a literal, a copy, or a stored block that does not fit the buffer of the caller.
static void test_output_past_the_buffer_is_refused(void)
{
    stream_begin();
    put_block_header(1u);
    put_fixed('a');
    put_fixed(256u);
    TEST_ASSERT_NOT_EQUAL(0, inflate_stream(0u));

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(1u);
    put_fixed('a');
    put_fixed(257u);
    put_code(0u, 5);
    put_fixed(256u);
    TEST_ASSERT_NOT_EQUAL(0, inflate_stream(2u));

    SshInflater.init(inflate_work);
    stream_begin();
    put_block_header(0u);
    s_bits = 24u;
    put_bits(4u, 16);
    put_bits(0xFFFBu, 16);
    put_bits(0x64636261u, 32);
    TEST_ASSERT_NOT_EQUAL(0, inflate_stream(2u));
}

// Each prefix below is a block that stops before its end.
static void prefix_block_header(void)
{
    put_bits(0u, 2);
}

static void prefix_dynamic_header(void)
{
    put_block_header(2u);
    put_bits(0u, 8);
}

static void prefix_code_length_code(void)
{
    put_block_header(2u);
    put_bits(0u, 10);
    put_bits(14u, 4);
    put_bits(3u, 9);
}

static void prefix_code_lengths(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(1u);
    put_cl(1u);
}

static void prefix_repeat(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(18u);
}

static void prefix_length_extra(void)
{
    put_block_header(1u);
    put_fixed('a');
    put_fixed(265u);
}

static void prefix_distance(void)
{
    put_block_header(1u);
    put_fixed('a');
    put_fixed(257u);
}

static void prefix_distance_extra(void)
{
    put_block_header(1u);
    put_fixed('a');
    put_fixed(257u);
    put_code(4u, 5);
}

// The stream of @p prefix after a filler block. Thus the stream ends on an octet right after the prefix.
static void stream_ending_after(void (*prefix)(void))
{
    stream_begin();
    prefix();
    const embed_word length = s_bits - 16u;
    stream_begin();
    put_fixed_filler(length);
    prefix();
    TEST_ASSERT_EQUAL_UINT(0u, s_bits % 8u);
}

// RFC 4253 sec 6.2: a block that stops inside a field waits in the carry for the next packet. The decompressor gives
// the whole blocks before it.
static void test_sec6_2_a_block_that_stops_inside_a_field_waits(void)
{
    void (*const prefix[])(void) = {prefix_block_header, prefix_dynamic_header, prefix_code_length_code,
                                    prefix_code_lengths, prefix_repeat,         prefix_length_extra,
                                    prefix_distance,     prefix_distance_extra};
    for (embed_word k = 0u; k < EMBED_SIZEOF(prefix) / EMBED_SIZEOF(prefix[0]); k++)
    {
        SshInflater.init(inflate_work);
        stream_ending_after(prefix[k]);
        TEST_ASSERT_EQUAL_INT(0, inflate_stream(EMBED_SIZEOF(s_out)));
        TEST_ASSERT_EQUAL_UINT8(200u, s_out[0]);
    }

    static const embed_u8 SHORT_FIELD[5] = {0x78u, 0x9Cu, 0x01u, 0x0Au, 0x00u};
    SshInflater.init(inflate_work);
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(SHORT_FIELD, EMBED_SIZEOF(SHORT_FIELD), EMBED_SIZEOF(s_out)));
    static const embed_u8 SHORT_BODY[10] = {0x78u, 0x9Cu, 0x01u, 0x0Au, 0x00u, 0xF5u, 0xFFu, 1u, 2u, 3u};
    SshInflater.init(inflate_work);
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(SHORT_BODY, EMBED_SIZEOF(SHORT_BODY), EMBED_SIZEOF(s_out)));
    TEST_ASSERT_EQUAL_UINT(0u, s_out_len);
}

// RFC 4253 sec 6.2: the decompressor refuses a block that stops past the bound of the carry.
static void test_sec6_2_a_block_past_the_carry_is_refused(void)
{
    stream_begin();
    put_block_header(0u);
    s_bits = 24u;
    put_bits(100u, 16);
    put_bits(0xFF9Bu, 16);
    s_bits += 80u * 8u;
    TEST_ASSERT_NOT_EQUAL(0, inflate_stream(EMBED_SIZEOF(s_out)));
}

// RFC 1951 sec 3.2.7: a dynamic block decodes with a run of code 16 after a length. Its code lengths give 'a' to 'd'
// 3 bits, and end-of-block and length 3 2 bits.
static void test_rfc1951_a_dynamic_block_repeats_a_length(void)
{
    stream_begin();
    put_dynamic_header(258u, 1u);
    put_zero_lengths(97u);
    put_cl(3u);
    put_cl(16u);
    put_bits(0u, 2);
    put_zero_lengths(155u);
    put_cl(2u);
    put_cl(2u);
    put_cl(1u);
    put_code(4u, 3);
    put_code(7u, 3);
    put_code(0u, 2);
    TEST_ASSERT_EQUAL_INT(0, inflate_stream(EMBED_SIZEOF(s_out)));
    TEST_ASSERT_EQUAL_UINT(2u, s_out_len);
    TEST_ASSERT_EQUAL_UINT8('a', s_out[0]);
    TEST_ASSERT_EQUAL_UINT8('d', s_out[1]);
}

// RFC 1951 sec 3.2.7: the decompressor refuses each dynamic block below. Each one has a bad count, a bad code-length
// code, a bad run, no end-of-block code, or a bad literal or distance code.
static void dynamic_code_count_too_high(void)
{
    put_dynamic_header(287u, 1u);
}

static void dynamic_distance_count_too_high(void)
{
    put_dynamic_header(257u, 31u);
}

static void dynamic_code_length_code_incomplete(void)
{
    put_block_header(2u);
    put_bits(0u, 14);
    put_bits(1u, 3);
    put_bits(0u, 9);
}

static void dynamic_code_length_code_over_full(void)
{
    put_block_header(2u);
    put_bits(0u, 14);
    put_bits(1u, 3);
    put_bits(1u, 3);
    put_bits(1u, 3);
    put_bits(0u, 3);
}

static void dynamic_code_length_code_empty(void)
{
    put_block_header(2u);
    put_bits(0u, 14);
    put_bits(0u, 12);
}

static void dynamic_repeat_at_the_start(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(16u);
}

static void dynamic_run_past_the_codes(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(18u);
    put_bits(127u, 7);
    put_cl(18u);
    put_bits(127u, 7);
}

static void dynamic_no_end_of_block(void)
{
    put_dynamic_header(257u, 1u);
    put_zero_lengths(258u);
}

static void dynamic_literals_over_full(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(1u);
    put_cl(1u);
    put_zero_lengths(254u);
    put_cl(1u);
    put_cl(1u);
}

static void dynamic_literals_incomplete(void)
{
    put_dynamic_header(257u, 1u);
    put_cl(2u);
    put_cl(2u);
    put_zero_lengths(254u);
    put_cl(2u);
    put_cl(1u);
}

static void dynamic_distances_over_full(void)
{
    put_dynamic_header(258u, 3u);
    put_zero_lengths(256u);
    put_cl(1u);
    put_cl(1u);
    put_cl(1u);
    put_cl(1u);
    put_cl(1u);
}

static void dynamic_distances_incomplete(void)
{
    put_dynamic_header(258u, 2u);
    put_zero_lengths(256u);
    put_cl(1u);
    put_cl(1u);
    put_cl(2u);
    put_cl(2u);
}

// A literal code of one code, the end of block. Thus the bit 1 names no symbol.
static void dynamic_literal_of_no_code(void)
{
    put_dynamic_header(257u, 1u);
    put_zero_lengths(256u);
    put_cl(1u);
    put_cl(1u);
    put_bits(1u, 1);
}

// A distance code of one code, distance 1. Thus the bit 1 names no distance.
static void dynamic_distance_of_no_code(void)
{
    put_block_header(1u);
    put_fixed('a');
    put_fixed(256u);
    put_dynamic_header(258u, 1u);
    put_zero_lengths(256u);
    put_cl(1u);
    put_cl(1u);
    put_cl(1u);
    put_code(1u, 1);
    put_bits(1u, 1);
}

static void test_rfc1951_each_bad_dynamic_block_is_refused(void)
{
    void (*const block[])(void) = {
        dynamic_code_count_too_high,        dynamic_distance_count_too_high, dynamic_code_length_code_incomplete,
        dynamic_code_length_code_over_full, dynamic_code_length_code_empty,  dynamic_repeat_at_the_start,
        dynamic_run_past_the_codes,         dynamic_no_end_of_block,         dynamic_literals_over_full,
        dynamic_literals_incomplete,        dynamic_distances_over_full,     dynamic_distances_incomplete,
        dynamic_literal_of_no_code,         dynamic_distance_of_no_code,
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(block) / EMBED_SIZEOF(block[0]); k++)
    {
        SshInflater.init(inflate_work);
        stream_begin();
        block[k]();
        TEST_ASSERT_NOT_EQUAL_MESSAGE(0, inflate_padded(), "a bad dynamic block decoded");
    }
}

// RFC 4253 sec 6.2: the window keeps the last 32 KB. Thus the history stops at the size of the window.
static void test_sec6_2_the_history_stops_at_the_window(void)
{
    static embed_u8 packet[7u + 1000u];
    packet[0] = 0x78u;
    packet[1] = 0x9Cu;
    packet[2] = 0x00u;
    packet[3] = 0xE8u;
    packet[4] = 0x03u;
    packet[5] = 0x17u;
    packet[6] = 0xFCu;
    TEST_ASSERT_EQUAL_INT(0, inflate_bytes(packet, EMBED_SIZEOF(packet), EMBED_SIZEOF(s_out)));
    for (embed_u32 k = 1u; k * 1000u <= SSH_INFLATE_WINDOW; k++)
    {
        TEST_ASSERT_EQUAL_INT(0, inflate_bytes(packet + 2, EMBED_SIZEOF(packet) - 2u, EMBED_SIZEOF(s_out)));
        TEST_ASSERT_EQUAL_UINT(1000u, s_out_len);
    }
    TEST_ASSERT_EQUAL_UINT32(SSH_INFLATE_WINDOW, s_inf.whist);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec6_2_one_packet_round_trips);
    RUN_TEST(test_sec6_2_successive_packets_round_trip_in_order);
    RUN_TEST(test_sec6_2_decompressor_history_resolves_back_references);
    RUN_TEST(test_sec6_2_re_initialization_starts_a_fresh_stream);
    RUN_TEST(test_empty_payload_round_trips);
    RUN_TEST(test_incompressible_payload_round_trips);
    RUN_TEST(test_all_byte_values_round_trip);
    RUN_TEST(test_garbage_input_is_refused);
    RUN_TEST(test_each_bad_header_and_call_is_refused);
    RUN_TEST(test_sec6_2_a_split_header_waits_for_the_next_packet);
    RUN_TEST(test_rfc1951_each_bad_fixed_or_stored_block_is_refused);
    RUN_TEST(test_output_past_the_buffer_is_refused);
    RUN_TEST(test_sec6_2_a_block_that_stops_inside_a_field_waits);
    RUN_TEST(test_sec6_2_a_block_past_the_carry_is_refused);
    RUN_TEST(test_rfc1951_a_dynamic_block_repeats_a_length);
    RUN_TEST(test_rfc1951_each_bad_dynamic_block_is_refused);
    RUN_TEST(test_sec6_2_the_history_stops_at_the_window);
    return UNITY_END();
}

#else // PROTOCORE_ENABLE_SSH_ZLIB

void setUp(void)
{
}
void tearDown(void)
{
}

static void test_this_configuration_does_not_build_it(void)
{
    TEST_IGNORE_MESSAGE("PROTOCORE_ENABLE_SSH_ZLIB is off");
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_this_configuration_does_not_build_it);
    return UNITY_END();
}

#endif
