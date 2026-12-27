// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Allen-Bradley DF1 full-duplex frame codec (services/fieldbus/df1/df1.h).
//
// Two published anchors hold this module. AB publication 1770-6.5.16 defines the block check
// character as the two's complement of the modulo-256 sum of the application data. Thus
// sum(data) + BCC == 0 (mod 256) is an identity of the arithmetic. The comment of each expected BCC
// below shows its sum.
//
// The other check of the frame is CRC-16/ARC (poly 0x8005 reflected as 0xA001, init 0, no final XOR).
// Its published check value is CRC("123456789") = 0xBB3D. The main case,
// test_crc_matches_the_published_check_value, tests it. That value fixes the reflection, the initial
// value and the final XOR together. With any of the three wrong, a real PLC refuses each frame of
// this codec.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/df1/df1.h"

#include <unity.h>

static embed_u8 df1_work[16]; // the borrow an entry takes; Df1 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The DF1 control characters are their ASCII code points.
void test_control_characters(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x10u, DF1_DLE);
    TEST_ASSERT_EQUAL_HEX8(0x02u, DF1_STX);
    TEST_ASSERT_EQUAL_HEX8(0x03u, DF1_ETX);
}

// The published check value of CRC-16/ARC: the CRC of the nine ASCII characters "123456789" is 0xBB3D.
void test_crc_matches_the_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    Df1V.crc_args.data = CHECK;
    Df1V.crc_args.len = EMBED_SIZEOF(CHECK);
    Df1.crc(df1_work);
    TEST_ASSERT_EQUAL_HEX16(0xBB3Du, Df1V.u16);

    // The initial value is zero and there is no final XOR. Thus an empty message CRCs to zero.
    Df1V.crc_args.data = CHECK;
    Df1V.crc_args.len = 0;
    Df1.crc(df1_work);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, Df1V.u16);
    static const embed_u8 ZERO[1] = {0x00};
    Df1V.crc_args.data = ZERO;
    Df1V.crc_args.len = 1;
    Df1.crc(df1_work);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, Df1V.u16);
}

// The BCC is the two's complement of the modulo-256 sum. Thus data and check always sum to zero.
void test_bcc_and_data_sum_to_zero(void)
{
    static const embed_u8 DATA[3] = {0x11, 0x22, 0x33}; // 0x11 + 0x22 + 0x33 = 0x66
    Df1V.bcc_args.data = DATA;
    Df1V.bcc_args.len = EMBED_SIZEOF(DATA);
    Df1.bcc(df1_work);
    embed_u8 bcc = Df1V.value;
    TEST_ASSERT_EQUAL_HEX8(0x9Au, bcc); // 0x100 - 0x66
    TEST_ASSERT_EQUAL_HEX8(0x00u, (embed_u8)(0x66u + bcc));

    // A sum of zero gives a check of zero, and not 0x100.
    static const embed_u8 ZERO_SUM[2] = {0x80, 0x80};
    Df1V.bcc_args.data = ZERO_SUM;
    Df1V.bcc_args.len = EMBED_SIZEOF(ZERO_SUM);
    Df1.bcc(df1_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, Df1V.value);
    Df1V.bcc_args.data = ZERO_SUM;
    Df1V.bcc_args.len = 0;
    Df1.bcc(df1_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, Df1V.value);

    // The identity holds for any run: the sum plus the BCC is zero.
    static const embed_u8 LONG[8] = {0xFF, 0x01, 0x7F, 0x80, 0x00, 0xAB, 0xCD, 0xEF};
    embed_u8 sum = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(LONG); i++)
    {
        sum = (embed_u8)(sum + LONG[i]);
    }
    Df1V.bcc_args.data = LONG;
    Df1V.bcc_args.len = EMBED_SIZEOF(LONG);
    Df1.bcc(df1_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, (embed_u8)(sum + Df1V.value));
}

// A full-duplex frame is DLE STX, the application data, DLE ETX, then the check octet.
//
// A protected typed logical read (CMD 0x0F, FNC 0xA2) of two octets from file 7, type 0x89:
//
// ```
//   DST 00, SRC 00, CMD 0F, STS 00, TNS 01 00, FNC A2, size 02, file 07, type 89, elem 00, sub 00
//   sum = 0x0F + 0x01 + 0xA2 + 0x02 + 0x07 + 0x89 = 15 + 1 + 162 + 2 + 7 + 137 = 324 = 0x144
//   modulo 256 = 0x44. Thus BCC = 0x100 - 0x44 = 0xBC
// ```
void test_bcc_frame_layout(void)
{
    static const embed_u8 DATA[12] = {0x00, 0x00, 0x0F, 0x00, 0x01, 0x00, 0xA2, 0x02, 0x07, 0x89, 0x00, 0x00};
    static const embed_u8 WANT[17] = {0x10, 0x02, 0x00, 0x00, 0x0F, 0x00, 0x01, 0x00, 0xA2,
                                      0x02, 0x07, 0x89, 0x00, 0x00, 0x10, 0x03, 0xBC};
    embed_u8 buf[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(buf)));
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(2u + 12u + 2u + 1u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 17);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, buf[17]);

    embed_u8 out[32];
    embed_word out_len = 0;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(DATA), out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out, EMBED_SIZEOF(DATA));
}

// The CRC form appends two octets, low byte first. The CRC covers the application data and the ETX
// octet. Thus it is the CRC of data || 0x03, and not the CRC of the data alone.
void test_crc_frame_covers_the_data_and_the_etx(void)
{
    static const embed_u8 DATA[3] = {0x11, 0x22, 0x33};
    static const embed_u8 DATA_PLUS_ETX[4] = {0x11, 0x22, 0x33, 0x03};
    embed_u8 buf[32];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(2u + 3u + 2u + 2u, n);
    TEST_ASSERT_EQUAL_HEX8(0x10u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[6]);

    Df1V.crc_args.data = DATA_PLUS_ETX;
    Df1V.crc_args.len = EMBED_SIZEOF(DATA_PLUS_ETX);
    Df1.crc(df1_work);
    embed_u16 want = Df1V.u16;
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(want & 0xFFu), buf[7]); // low byte first
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(want >> 8), buf[8]);
    // The CRC of the data alone is a different value. Thus a codec that omitted the ETX would differ.
    Df1V.crc_args.data = DATA;
    Df1V.crc_args.len = EMBED_SIZEOF(DATA);
    Df1.crc(df1_work);
    TEST_ASSERT_TRUE(want != Df1V.u16);

    embed_u8 out[32];
    embed_word out_len = 0;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(3u, out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out, 3);
}

// The codec sends a data octet equal to DLE twice. Thus the receiver cannot take it for the start of
// a control sequence. The doubled pair un-stuffs back to one octet.
void test_dle_bytes_are_doubled_on_the_wire(void)
{
    static const embed_u8 DATA[3] = {0x10, 0x41, 0x10};
    // sum = 0x10 + 0x41 + 0x10 = 0x61. Thus BCC = 0x100 - 0x61 = 0x9F
    static const embed_u8 WANT[10] = {0x10, 0x02, 0x10, 0x10, 0x41, 0x10, 0x10, 0x10, 0x03, 0x9F};
    embed_u8 buf[32];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(10u, n); // 2 + (3 data + 2 stuffing) + 2 + 1
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 10);

    embed_u8 out[32];
    embed_word out_len = 0;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(3u, out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out, 3);

    // A doubled DLE counts once in the check. Thus the BCC is over the un-stuffed data.
    Df1V.bcc_args.data = DATA;
    Df1V.bcc_args.len = EMBED_SIZEOF(DATA);
    Df1.bcc(df1_work);
    TEST_ASSERT_EQUAL_HEX8(Df1V.value, buf[n - 1]);

    // An ETX inside the data needs no stuffing: only DLE is a lead-in.
    static const embed_u8 WITH_ETX[2] = {0x03, 0x02};
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = WITH_ETX;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(WITH_ETX);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(7u, n);
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(2u, out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WITH_ETX, out, 2);
}

// The parser must give back each frame of the builder unchanged. The data has each octet value, and
// the control characters are among them.
void test_round_trip_over_every_octet_value(void)
{
    embed_u8 data[256];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)i;
    }
    embed_u8 buf[600];
    embed_u8 out[300];
    embed_word out_len = 0;

    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = data;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(data);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(2u + 256u + 1u + 2u + 1u, n); // one DLE in the range. Thus one stuffing octet
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(data), out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(data, out, EMBED_SIZEOF(data));

    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = data;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(data);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(2u + 256u + 1u + 2u + 2u, n);
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(data), out_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(data, out, EMBED_SIZEOF(data));
}

// A zero-length message is a legal frame: DLE STX DLE ETX plus the check.
void test_empty_message(void)
{
    embed_u8 buf[16];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = EMBED_NULL;
    Df1V.build_frame_args.data_len = 0;
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    static const embed_u8 WANT[5] = {0x10, 0x02, 0x10, 0x03, 0x00}; // empty sum -> BCC 0
    TEST_ASSERT_EQUAL_size_t(5u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 5);

    embed_u8 out[8];
    embed_word out_len = 0xFFFF;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(0u, out_len);

    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = EMBED_NULL;
    Df1V.build_frame_args.data_len = 0;
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(6u, n);
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(0u, out_len);
}

// A corrupted octet must not verify. One flipped bit of an application-data octet changes the sum.
// One flipped bit of the check octet also fails.
void test_a_corrupted_frame_fails_its_check(void)
{
    static const embed_u8 DATA[4] = {0x41, 0x42, 0x43, 0x44};
    embed_u8 buf[24];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(9u, n);

    embed_u8 out[16];
    embed_word out_len = 0;
    for (embed_word i = 2; i < n; i++)
    {
        if (i == n - 3 || i == n - 2) // the DLE ETX terminator, not data
        {
            continue;
        }
        embed_u8 bad[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
        bad[i] ^= 0x01;
        Df1V.parse_frame_args.buf = bad;
        Df1V.parse_frame_args.len = n;
        Df1V.parse_frame_args.check = DF1_CHECK_BCC;
        Df1V.parse_frame_args.out = out;
        Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
        Df1V.parse_frame_args.out_len = &out_len;
        Df1.parse_frame(df1_work);
        TEST_ASSERT_FALSE_MESSAGE(Df1V.ok, "corrupted octet accepted");
    }

    // The same for the CRC form.
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    n = Df1V.n;
    for (embed_word i = 2; i < n; i++)
    {
        if (i == n - 4 || i == n - 3)
        {
            continue;
        }
        embed_u8 bad[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
        bad[i] ^= 0x01;
        Df1V.parse_frame_args.buf = bad;
        Df1V.parse_frame_args.len = n;
        Df1V.parse_frame_args.check = DF1_CHECK_CRC;
        Df1V.parse_frame_args.out = out;
        Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
        Df1V.parse_frame_args.out_len = &out_len;
        Df1.parse_frame(df1_work);
        TEST_ASSERT_FALSE_MESSAGE(Df1V.ok, "corrupted octet accepted");
    }
}

// The parse refuses a frame that does not start with DLE STX, or does not reach DLE ETX.
void test_framing_refusals(void)
{
    embed_u8 out[16];
    embed_word out_len = 0;

    static const embed_u8 NO_STX[6] = {0x10, 0x05, 0x41, 0x10, 0x03, 0xBF};
    Df1V.parse_frame_args.buf = NO_STX;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(NO_STX);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    static const embed_u8 NO_DLE[6] = {0x00, 0x02, 0x41, 0x10, 0x03, 0xBF};
    Df1V.parse_frame_args.buf = NO_DLE;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(NO_DLE);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    static const embed_u8 NO_ETX[5] = {0x10, 0x02, 0x41, 0x42, 0x43}; // no terminator at all
    Df1V.parse_frame_args.buf = NO_ETX;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(NO_ETX);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    // A DLE followed by something that is neither DLE nor ETX is an unexpected control symbol.
    static const embed_u8 BAD_ESCAPE[7] = {0x10, 0x02, 0x41, 0x10, 0x06, 0x10, 0x03};
    Df1V.parse_frame_args.buf = BAD_ESCAPE;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(BAD_ESCAPE);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    // A DLE as the very last octet has no partner.
    static const embed_u8 TRAILING_DLE[5] = {0x10, 0x02, 0x41, 0x42, 0x10};
    Df1V.parse_frame_args.buf = TRAILING_DLE;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(TRAILING_DLE);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    // Shorter than DLE STX DLE ETX plus a check.
    static const embed_u8 STUB[4] = {0x10, 0x02, 0x10, 0x03};
    Df1V.parse_frame_args.buf = STUB;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(STUB);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
    Df1V.parse_frame_args.buf = STUB;
    Df1V.parse_frame_args.len = 5;
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
    Df1V.parse_frame_args.buf = EMBED_NULL;
    Df1V.parse_frame_args.len = 8;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
    Df1V.parse_frame_args.buf = STUB;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(STUB);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = EMBED_NULL;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
}

// A frame that ends at its DLE ETX has no room for its check octets. Thus the parse refuses it for each check.
void test_a_frame_without_its_check_octets_is_refused(void)
{
    static const embed_u8 NO_CRC[6] = {0x10, 0x02, 0x41, 0x42, 0x10, 0x03};
    static const embed_u8 NO_BCC[5] = {0x10, 0x02, 0x41, 0x10, 0x03};
    embed_u8 out[16];
    embed_word out_len = 0;

    Df1V.parse_frame_args.buf = NO_CRC;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(NO_CRC);
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    Df1V.parse_frame_args.buf = NO_BCC;
    Df1V.parse_frame_args.len = EMBED_SIZEOF(NO_BCC);
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
}

// A destination too small for the un-stuffed data stops the parse, and the parse writes nothing past
// it. A build that does not fit reports 0, and not a part of a frame.
void test_capacity_refusals(void)
{
    static const embed_u8 DATA[4] = {0x41, 0x42, 0x43, 0x44};
    embed_u8 buf[24];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(9u, n);

    embed_u8 small[3];
    embed_word out_len = 0;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = small;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(small);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);
    embed_u8 exact[4];
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = exact;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(exact);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(4u, out_len);

    // A doubled DLE takes one octet of the destination, and not two octets.
    static const embed_u8 DLE_DATA[2] = {0x10, 0x10};
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DLE_DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DLE_DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    n = Df1V.n;
    TEST_ASSERT_EQUAL_size_t(9u, n); // 2 + 4 + 2 + 1
    embed_u8 two[2];
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = two;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(two);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_size_t(2u, out_len);
    embed_u8 one[1];
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_BCC;
    Df1V.parse_frame_args.out = one;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(one);
    Df1V.parse_frame_args.out_len = &out_len;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_FALSE(Df1V.ok);

    // Build refusals.
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = 8;
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    TEST_ASSERT_EQUAL_size_t(0u, Df1V.n);
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = 9;
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    TEST_ASSERT_EQUAL_size_t(9u, Df1V.n);
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = 9;
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    TEST_ASSERT_EQUAL_size_t(0u, Df1V.n); // needs 10
    Df1V.build_frame_args.buf = EMBED_NULL;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    TEST_ASSERT_EQUAL_size_t(0u, Df1V.n);
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = EMBED_NULL;
    Df1V.build_frame_args.data_len = 4;
    Df1V.build_frame_args.check = DF1_CHECK_BCC;
    Df1.build_frame(df1_work);
    TEST_ASSERT_EQUAL_size_t(0u, Df1V.n);
}

// The out_len pointer is optional: a caller that only wants the check verified may omit it.
void test_out_len_is_optional(void)
{
    static const embed_u8 DATA[2] = {0x41, 0x42};
    embed_u8 buf[16];
    embed_u8 out[8];
    Df1V.build_frame_args.buf = buf;
    Df1V.build_frame_args.cap = EMBED_SIZEOF(buf);
    Df1V.build_frame_args.data = DATA;
    Df1V.build_frame_args.data_len = EMBED_SIZEOF(DATA);
    Df1V.build_frame_args.check = DF1_CHECK_CRC;
    Df1.build_frame(df1_work);
    embed_word n = Df1V.n;
    Df1V.parse_frame_args.buf = buf;
    Df1V.parse_frame_args.len = n;
    Df1V.parse_frame_args.check = DF1_CHECK_CRC;
    Df1V.parse_frame_args.out = out;
    Df1V.parse_frame_args.out_cap = EMBED_SIZEOF(out);
    Df1V.parse_frame_args.out_len = EMBED_NULL;
    Df1.parse_frame(df1_work);
    TEST_ASSERT_TRUE(Df1V.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out, 2);
}
