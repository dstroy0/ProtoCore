// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// transport/zlib.c (RFC 1950, RFC 1951, RFC 4253 sec 6.2) is the compressor half of the
// zlib@openssh.com stream. These tests check the header that opens it and the history it keeps.
// They also check the bound that a caller sizes its destination by.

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

static void test_rfc1950_header_is_emitted_once_at_stream_start(void)
{
    const embed_u8 msg[] = "the quick brown fox";
    embed_u8 out[512];
    const embed_word n = compress_one(msg, EMBED_SIZEOF(msg) - 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_GREATER_THAN_size_t(2u, n);

    // "CM ... identifies the compression method used in the file. CM = 8 denotes the "deflate"
    // compression method", in CMF bits 0 to 3.
    TEST_ASSERT_EQUAL_UINT8(8u, out[0] & 0x0Fu);

    // "CINFO is the base-2 logarithm of the LZ77 window size, minus eight (CINFO=7 indicates a 32K
    // window size). Values of CINFO above 7 are not allowed."
    TEST_ASSERT_LESS_OR_EQUAL_UINT8(7u, (embed_u8)(out[0] >> 4));

    // "The FCHECK value must be such that CMF and FLG, when viewed as a 16-bit unsigned integer
    // stored in MSB order (CMF*256 + FLG), is a multiple of 31."
    const embed_u16 hdr = (embed_u16)(((embed_u16)out[0] << 8) | out[1]);
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)(hdr % 31u));

    // FDICT is FLG bit 5. The stream uses no preset dictionary. Thus no DICTID follows the two bytes.
    TEST_ASSERT_EQUAL_UINT8(0u, (embed_u8)((out[1] >> 5) & 1u));
}

// The header opens the stream. It does not open each packet. A second packet continues the stream.
static void test_rfc1950_header_is_not_repeated_per_packet(void)
{
    const embed_u8 msg[] = "abcabcabcabc";
    embed_u8 first[512], second[512];
    (void)compress_one(msg, EMBED_SIZEOF(msg) - 1, first, EMBED_SIZEOF(first));
    const embed_word n2 = compress_one(msg, EMBED_SIZEOF(msg) - 1, second, EMBED_SIZEOF(second));

    // A repeated header would put CM = 8 at the front of the second packet with a multiple-of-31
    // check word; the second packet instead opens mid-stream.
    const embed_u16 hdr2 = (embed_u16)(((embed_u16)second[0] << 8) | second[1]);
    TEST_ASSERT_FALSE((second[0] & 0x0Fu) == 8u && (hdr2 % 31u) == 0u && n2 > 2u && second[0] == first[0] &&
                      second[1] == first[1]);
}

// "passed from one packet to the next." The history makes a repeat of an earlier packet cost less
// than the first copy. The context carries across packets for this reason.
static void test_sec6_2_history_carries_across_packets(void)
{
    static const embed_u8 msg[] = "a string long enough to be worth a back reference, twice over now";
    const embed_word len = EMBED_SIZEOF(msg) - 1;

    embed_u8 c1[1024], c2[1024];
    const embed_word n1 = compress_one(msg, len, c1, EMBED_SIZEOF(c1));
    const embed_word n2 = compress_one(msg, len, c2, EMBED_SIZEOF(c2));

    // The compressor matches the second copy against the first out of the window. Thus it costs less.
    TEST_ASSERT_LESS_THAN_size_t(n1, n2);
}

// A highly repetitive payload is where the back references pay, and it must still come back exact.
static void test_repetitive_payload_round_trips_and_shrinks(void)
{
    embed_u8 src[1024];
    for (embed_word k = 0; k < EMBED_SIZEOF(src); k++)
    {
        src[k] = (embed_u8)('A' + (k % 4u));
    }
    embed_u8 comp[4096], back[4096];
    const embed_word cn = compress_one(src, EMBED_SIZEOF(src), comp, EMBED_SIZEOF(comp));
    const embed_word bn = expand_one(comp, cn, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(src), bn);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, back, EMBED_SIZEOF(src));
    TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(src), cn);
}

// ssh_deflate_bound is what a caller sizes its destination by. Thus it has to cover the worst case.
static void test_deflate_bound_covers_incompressible_input(void)
{
    embed_u8 src[512];
    for (embed_word k = 0; k < EMBED_SIZEOF(src); k++)
    {
        src[k] = (embed_u8)((k * 61u + 7u) & 0xFFu);
    }
    embed_u8 comp[4096];
    const embed_word cn = compress_one(src, EMBED_SIZEOF(src), comp, EMBED_SIZEOF(comp));
    TEST_ASSERT_LESS_OR_EQUAL_size_t(ssh_deflate_bound(EMBED_SIZEOF(src)), cn);
}

// The compressor refuses a destination that is too small, and does not write half of it.
static void test_undersized_destination_is_refused(void)
{
    const embed_u8 msg[] = "something that will not fit in four bytes";
    embed_u8 comp[4];
    embed_word out = 0;
    int zlib_n = Zlib.packet(zlib_work, &s_def, msg, EMBED_SIZEOF(msg) - 1, comp, EMBED_SIZEOF(comp), &out);
    TEST_ASSERT_NOT_EQUAL(0, zlib_n);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_rfc1950_header_is_emitted_once_at_stream_start);
    RUN_TEST(test_rfc1950_header_is_not_repeated_per_packet);
    RUN_TEST(test_sec6_2_history_carries_across_packets);
    RUN_TEST(test_repetitive_payload_round_trips_and_shrinks);
    RUN_TEST(test_deflate_bound_covers_incompressible_input);
    RUN_TEST(test_undersized_destination_is_refused);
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
