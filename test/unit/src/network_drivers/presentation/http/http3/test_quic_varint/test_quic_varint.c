// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the QUIC variable-length integer codec
// (network_drivers/presentation/http/http3/quic_varint.h).
//
// RFC 9000 Appendix A.1 publishes four sample encodings and the values they decode to. Those four
// pairs are the load-bearing case: they pin the two-bit length prefix, the big-endian body, and the
// masking of the prefix out of the first byte all at once, and every length class of Table 4 is
// represented. The rest of the file walks Table 4's range column, which fixes exactly where the
// encoder must step from 1 to 2 to 4 to 8 bytes.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"

#include <unity.h>

static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// One published pair: the length, the encoding, and the decode all have to agree.
static void vector(embed_u64 value, const embed_u8 *bytes, embed_word n)
{
    embed_u8 out[8];
    embed_u64 v = 0;
    embed_word consumed = 0;

    embed_word quic_varint_n = QuicVarint.len(quic_varint_work, value);
    TEST_ASSERT_EQUAL_UINT(n, quic_varint_n);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(out)));
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), value);
    TEST_ASSERT_EQUAL_UINT(n, quic_varint_n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(bytes, out, n);

    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, bytes, n, &v, &consumed);
    TEST_ASSERT_TRUE(quic_varint_ok);
    TEST_ASSERT_EQUAL_UINT(n, consumed);
    TEST_ASSERT_EQUAL_UINT64(value, v);
}

// RFC 9000 Appendix A.1: "the eight-byte sequence 0xc2197c5eff14e88c decodes to the decimal value
// 151,288,809,941,952,652; the four-byte sequence 0x9d7f3e7d decodes to 494,878,333. The two-byte
// sequence 0x7bbd decodes to 15,293; and the single byte 0x25 decodes to 37".
void test_rfc9000_appendix_a1_vectors(void)
{
    static const embed_u8 ONE[1] = {0x25};
    static const embed_u8 TWO[2] = {0x7b, 0xbd};
    static const embed_u8 FOUR[4] = {0x9d, 0x7f, 0x3e, 0x7d};
    static const embed_u8 EIGHT[8] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};

    vector(37u, ONE, 1);
    vector(15293u, TWO, 2);
    vector(494878333u, FOUR, 4);
    vector(151288809941952652ull, EIGHT, 8);
}

// Appendix A.1's last clause: 37 is also spelled 0x4025. Sec 16 permits a non-minimal encoding for
// every field but a frame type. Thus the decoder must take it and report two bytes consumed.
void test_non_minimal_encoding_decodes(void)
{
    static const embed_u8 NM[2] = {0x40, 0x25};
    embed_u64 v = 0;
    embed_word consumed = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, NM, EMBED_SIZEOF(NM), &v, &consumed);
    TEST_ASSERT_TRUE(quic_varint_ok);
    TEST_ASSERT_EQUAL_UINT(2u, consumed);
    TEST_ASSERT_EQUAL_UINT64(37u, v);

    // The encoder still emits the shortest form for the same value.
    embed_u8 out[8];
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), 37u);
    TEST_ASSERT_EQUAL_UINT(1u, quic_varint_n);
    TEST_ASSERT_EQUAL_HEX8(0x25, out[0]);
}

// RFC 9000 Table 4 ranges: 0-63 in 1 byte, 0-16383 in 2, 0-1073741823 in 4, 0-4611686018427387903
// in 8. Each pair below is the last value of one row and the first of the next.
void test_table4_length_boundaries(void)
{
    embed_word quic_varint_n = QuicVarint.len(quic_varint_work, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 63u);
    TEST_ASSERT_EQUAL_UINT(1u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 64u);
    TEST_ASSERT_EQUAL_UINT(2u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 16383u);
    TEST_ASSERT_EQUAL_UINT(2u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 16384u);
    TEST_ASSERT_EQUAL_UINT(4u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 1073741823u);
    TEST_ASSERT_EQUAL_UINT(4u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 1073741824u);
    TEST_ASSERT_EQUAL_UINT(8u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 4611686018427387903ull);
    TEST_ASSERT_EQUAL_UINT(8u, quic_varint_n);

    // 2^62-1 is the top of the last row, and QUIC_VARINT_MAX must be that same number.
    TEST_ASSERT_EQUAL_UINT64(4611686018427387903ull, (embed_u64)QUIC_VARINT_MAX);
}

// Each row's boundary value encodes with its row's 2MSB prefix (00 / 01 / 10 / 11) and zero body
// bits elsewhere, which is what makes the first value of a row distinguishable from the last of the
// previous one on the wire.
void test_boundary_encodings_carry_their_prefix(void)
{
    embed_u8 out[8];

    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), 63u);
    TEST_ASSERT_EQUAL_UINT(1u, quic_varint_n);
    TEST_ASSERT_EQUAL_HEX8(0x3f, out[0]); // 00 111111

    static const embed_u8 WANT64[2] = {0x40, 0x40}; // 01 000000 01000000
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), 64u);
    TEST_ASSERT_EQUAL_UINT(2u, quic_varint_n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT64, out, 2);

    static const embed_u8 WANT16383[2] = {0x7f, 0xff}; // 01 111111 11111111
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), 16383u);
    TEST_ASSERT_EQUAL_UINT(2u, quic_varint_n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT16383, out, 2);

    static const embed_u8 WANT16384[4] = {0x80, 0x00, 0x40, 0x00}; // 10 + 0x00004000
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), 16384u);
    TEST_ASSERT_EQUAL_UINT(4u, quic_varint_n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT16384, out, 4);

    static const embed_u8 WANTMAX[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}; // 11 + all ones
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), QUIC_VARINT_MAX);
    TEST_ASSERT_EQUAL_UINT(8u, quic_varint_n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANTMAX, out, 8);
}

// Table 4 stops at 2^62-1. Thus anything above it has no encoding at all.
void test_above_the_62_bit_range_is_refused(void)
{
    embed_u8 out[8];
    embed_word quic_varint_n = QuicVarint.len(quic_varint_work, QUIC_VARINT_MAX + 1u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
    quic_varint_n = QuicVarint.len(quic_varint_work, 0xFFFFFFFFFFFFFFFFull);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, EMBED_SIZEOF(out), QUIC_VARINT_MAX + 1u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
}

// A buffer shorter than the encoding writes nothing and not a truncated integer.
void test_encode_refuses_a_short_buffer(void)
{
    embed_u8 out[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(out)));
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out, 1, 16384u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
    TEST_ASSERT_EQUAL_HEX8(0xAA, out[0]);
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, 3, 16384u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, 7, QUIC_VARINT_MAX);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, 0, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, quic_varint_n);

    // cap exactly equal to the encoding length is enough.
    quic_varint_n = QuicVarint.encode(quic_varint_work, out, 4, 16384u);
    TEST_ASSERT_EQUAL_UINT(4u, quic_varint_n);
}

// The first byte announces the total length. Thus a buffer holding fewer bytes than that is refused
// and not read past its end.
void test_decode_refuses_a_truncated_input(void)
{
    static const embed_u8 TRUNC4[2] = {0x9d, 0x7f}; // prefix 10 -> 4 bytes, only 2 present
    static const embed_u8 TRUNC8[7] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8};
    static const embed_u8 TRUNC2[1] = {0x7b};
    embed_u64 v = 0xDEADBEEFu;
    embed_word consumed = 99u;

    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, TRUNC4, EMBED_SIZEOF(TRUNC4), &v, &consumed);
    TEST_ASSERT_FALSE(quic_varint_ok);
    quic_varint_ok = QuicVarint.decode(quic_varint_work, TRUNC8, EMBED_SIZEOF(TRUNC8), &v, &consumed);
    TEST_ASSERT_FALSE(quic_varint_ok);
    quic_varint_ok = QuicVarint.decode(quic_varint_work, TRUNC2, EMBED_SIZEOF(TRUNC2), &v, &consumed);
    TEST_ASSERT_FALSE(quic_varint_ok);
    quic_varint_ok = QuicVarint.decode(quic_varint_work, TRUNC2, 0, &v, &consumed);
    TEST_ASSERT_FALSE(quic_varint_ok);
}

// Encode then decode returns the same value for every length class and both ends of each row.
void test_round_trip_over_every_length_class(void)
{
    static const embed_u64 VALUES[] = {
        0u,
        1u,
        63u,
        64u,
        16383u,
        16384u,
        1u << 20,
        1073741823u,
        1073741824u,
        1ull << 40,
        QUIC_VARINT_MAX - 1u,
        QUIC_VARINT_MAX,
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(VALUES) / EMBED_SIZEOF(VALUES[0]); i++)
    {
        embed_u8 buf[8];
        embed_u64 v = 0;
        embed_word consumed = 0;
        embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, buf, EMBED_SIZEOF(buf), VALUES[i]);
        embed_word n = quic_varint_n;
        TEST_ASSERT_TRUE(n == 1u || n == 2u || n == 4u || n == 8u);
        embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, buf, n, &v, &consumed);
        TEST_ASSERT_TRUE(quic_varint_ok);
        TEST_ASSERT_EQUAL_UINT(n, consumed);
        TEST_ASSERT_EQUAL_UINT64(VALUES[i], v);
    }
}
