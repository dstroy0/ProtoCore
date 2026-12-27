// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEC 60870-5-101 / -104 telecontrol codec (services/energy/iec60870/iec60870.h).
//
// IEC 60870-5-104 is not a free document. Thus the APCI cases use the layout of the control field that other sources
// publish. In the I format, bit 1 of octet 1 is 0, and bits 8-2 have the low 7 bits of a 15-bit send sequence number.
// Octet 2 has the high 8 bits. Octets 3 and 4 have the receive sequence number in the same form.
//
// Each U-format command sets one pair of bits. The values are STARTDT act 0x07 and con 0x0B, STOPDT act 0x13 and con
// 0x23, and TESTFR act 0x43 and con 0x83. The FT1.2 checksum is the 8-bit sum of its fields. The information objects
// are little-endian two's complement.
//
// The case test_rfc_free_sequence_numbers_span_fifteen_bits checks the shift of one bit. A station that reads N(S) one
// bit off acknowledges the wrong telegram, and it loses or repeats measurements.

#include "memoria_operor/memoria_operor.h"
#include "services/energy/iec60870/iec60870.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The FT1.2 check octet, by its definition: the 8-bit sum of the octets it covers.
static embed_u8 sum8(const embed_u8 *p, embed_word n)
{
    embed_u8 s = 0;
    for (embed_word i = 0; i < n; i++)
    {
        s = (embed_u8)(s + p[i]);
    }
    return s;
}

// --- IEC 60870-5-104 APCI -------------------------------------------------------------------------

// The APCI has 6 octets: the start 0x68, the length of the APDU, and the control field of 4 octets. The length counts
// the control field and the ASDU. Bit 1 of octet 1 is 0 in the I format only.
void test_iec104_i_format_field_layout(void)
{
    static const embed_u8 ASDU[3] = {0x01, 0x02, 0x03};
    embed_u8 buf[64];
    embed_word n = protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 1u, 2u, ASDU, EMBED_SIZEOF(ASDU));

    TEST_ASSERT_EQUAL_UINT(IEC104_APCI_LEN + EMBED_SIZEOF(ASDU), n);
    TEST_ASSERT_EQUAL_HEX8(IEC_START_104, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(4u + 3u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[2]); // N(S) 1 shifted left one, bit 1 clear
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x04u, buf[4]); // N(R) 2 shifted left one
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ASDU, buf + 6, EMBED_SIZEOF(ASDU));
}

// Both sequence numbers are 15 bits: 0 .. 32767. Octet 1 holds the low 7 in its top 7 bits, octet 2
// the high 8. Thus 0x1234 becomes octet1 = (0x1234 << 1) & 0xFE = 0x68 and octet2 = 0x1234 >> 7 = 0x24.
void test_iec104_sequence_numbers_span_fifteen_bits(void)
{
    static const embed_u16 SEQS[] = {0u, 1u, 127u, 128u, 0x1234u, 32766u, 32767u};
    for (embed_word i = 0; i < EMBED_SIZEOF(SEQS) / EMBED_SIZEOF(SEQS[0]); i++)
    {
        embed_u8 buf[16];
        Iec104Apci a;
        embed_word consumed = 0;
        embed_u16 s = SEQS[i];
        embed_word n = protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), s, (embed_u16)(32767u - s), EMBED_NULL, 0);

        TEST_ASSERT_EQUAL_HEX8((embed_u8)((s << 1) & 0xFEu), buf[2]);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(s >> 7), buf[3]);
        TEST_ASSERT_EQUAL_UINT(6u, n);
        TEST_ASSERT_TRUE(protocore_iec104_parse(buf, n, &a, &consumed));
        TEST_ASSERT_EQUAL_INT(IEC104_I, a.format);
        TEST_ASSERT_EQUAL_UINT16(s, a.ns);
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(32767u - s), a.nr);
        TEST_ASSERT_EQUAL_UINT(6u, consumed);
        TEST_ASSERT_NULL(a.asdu);
    }
    // The specific octet pair that the comment above gives.
    embed_u8 buf[16];
    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 0x1234u, 0u, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_HEX8(0x68u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x24u, buf[3]);
}

// The supervisory format acknowledges only: octet 1 is 0x01 (bit 1 set, bit 2 clear) and carries no
// send sequence number at all.
void test_iec104_s_format(void)
{
    embed_u8 buf[16];
    Iec104Apci a;
    TEST_ASSERT_EQUAL_UINT(IEC104_APCI_LEN, protocore_iec104_build_s(buf, EMBED_SIZEOF(buf), 9u));
    TEST_ASSERT_EQUAL_HEX8(IEC_START_104, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(4u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x12u, buf[4]); // N(R) 9 shifted left one
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);

    TEST_ASSERT_TRUE(protocore_iec104_parse(buf, IEC104_APCI_LEN, &a, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IEC104_S, a.format);
    TEST_ASSERT_EQUAL_UINT16(9u, a.nr);
    TEST_ASSERT_NULL(a.asdu);
}

// Each U-format command has bits 1 and 2 set, and the I and S formats do not. It also has one of the six higher bits.
void test_iec104_u_format_commands(void)
{
    static const embed_u8 CMDS[] = {IEC104_STARTDT_ACT, IEC104_STARTDT_CON, IEC104_STOPDT_ACT,
                                    IEC104_STOPDT_CON,  IEC104_TESTFR_ACT,  IEC104_TESTFR_CON};
    for (embed_word i = 0; i < EMBED_SIZEOF(CMDS) / EMBED_SIZEOF(CMDS[0]); i++)
    {
        embed_u8 buf[16];
        Iec104Apci a;
        TEST_ASSERT_EQUAL_HEX8(0x03u, (embed_u8)(CMDS[i] & 0x03u)); // the U-format marker bits
        TEST_ASSERT_EQUAL_UINT(IEC104_APCI_LEN, protocore_iec104_build_u(buf, EMBED_SIZEOF(buf), CMDS[i]));
        TEST_ASSERT_EQUAL_HEX8(4u, buf[1]);
        TEST_ASSERT_EQUAL_HEX8(CMDS[i], buf[2]);
        TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
        TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);
        TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);

        TEST_ASSERT_TRUE(protocore_iec104_parse(buf, IEC104_APCI_LEN, &a, EMBED_NULL));
        TEST_ASSERT_EQUAL_INT(IEC104_U, a.format);
        TEST_ASSERT_EQUAL_HEX8(CMDS[i], a.u_cmd);
    }
}

// The parse refuses each text that is no complete APDU. The case has a wrong start octet, an APDU length below the four
// control octets, and a frame that is not all in the buffer.
void test_iec104_parse_rejects_malformed_apdus(void)
{
    static const embed_u8 ASDU[3] = {1, 2, 3};
    embed_u8 buf[32];
    Iec104Apci a;
    embed_word n = protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 1u, 1u, ASDU, EMBED_SIZEOF(ASDU));

    TEST_ASSERT_TRUE(protocore_iec104_parse(buf, n, &a, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(ASDU), a.asdu_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ASDU, a.asdu, EMBED_SIZEOF(ASDU));

    TEST_ASSERT_FALSE(protocore_iec104_parse(buf, n - 1u, &a, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(buf, 1u, &a, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(EMBED_NULL, n, &a, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(buf, n, EMBED_NULL, EMBED_NULL));

    embed_u8 saved = buf[0];
    buf[0] = 0x69u;
    TEST_ASSERT_FALSE(protocore_iec104_parse(buf, n, &a, EMBED_NULL));
    buf[0] = saved;
    buf[1] = 3u; // an APDU length that cannot even cover the control field
    TEST_ASSERT_FALSE(protocore_iec104_parse(buf, n, &a, EMBED_NULL));
}

// The APDU length octet caps the ASDU at 249 (253 minus the 4 control octets), and a buffer that
// cannot hold the whole APDU writes nothing.
void test_iec104_build_refuses_oversized_or_unbuffered_apdus(void)
{
    embed_u8 big[250];
    embed_u8 buf[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));

    TEST_ASSERT_EQUAL_UINT(255u, protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 0u, 0u, big, 249u));
    TEST_ASSERT_EQUAL_HEX8(253u, buf[1]);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 0u, 0u, big, 250u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_i(buf, 8u, 0u, 0u, big, 4u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_i(EMBED_NULL, EMBED_SIZEOF(buf), 0u, 0u, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 0u, 0u, EMBED_NULL, 4u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_s(buf, IEC104_APCI_LEN - 1u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec104_build_u(buf, IEC104_APCI_LEN - 1u, IEC104_STARTDT_ACT));
}

// --- the ASDU header and the Information Object Address -------------------------------------------

// The header has six octets. Octet 1 is the type id. Octet 2 is the variable structure qualifier, with SQ in bit 8 and
// the count of elements in bits 7-1. Octet 3 is the cause of transmission, with T in bit 8, P/N in bit 7 and the cause
// in bits 6-1. Then come the originator address and the little-endian common address of two octets.
void test_asdu_header_field_layout(void)
{
    IecAsduHeader h;
    IecAsduHeader got;
    embed_u8 buf[16];
    embed_word consumed = 0;

    h.type_id = IEC_TYPE_M_ME_NC_1;
    h.sq = EMBED_TRUE;
    h.count = 3u;
    h.test = EMBED_FALSE;
    h.negative = EMBED_TRUE;
    h.cot = IEC_COT_ACT_CON;
    h.orig_addr = 0x11u;
    h.common_addr = 0x1234u;

    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_asdu_build_header(buf, EMBED_SIZEOF(buf), &h));
    TEST_ASSERT_EQUAL_HEX8(13u, buf[0]);   // M_ME_NC_1
    TEST_ASSERT_EQUAL_HEX8(0x83u, buf[1]); // SQ set | count 3
    TEST_ASSERT_EQUAL_HEX8(0x47u, buf[2]); // P/N set | cause 7
    TEST_ASSERT_EQUAL_HEX8(0x11u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x34u, buf[4]); // common address, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x12u, buf[5]);

    TEST_ASSERT_TRUE(protocore_iec_asdu_parse_header(buf, 6u, &got, &consumed));
    TEST_ASSERT_EQUAL_UINT(6u, consumed);
    TEST_ASSERT_EQUAL_UINT8(h.type_id, got.type_id);
    TEST_ASSERT_TRUE(got.sq);
    TEST_ASSERT_EQUAL_UINT8(3u, got.count);
    TEST_ASSERT_FALSE(got.test);
    TEST_ASSERT_TRUE(got.negative);
    TEST_ASSERT_EQUAL_UINT8(IEC_COT_ACT_CON, got.cot);
    TEST_ASSERT_EQUAL_UINT8(0x11u, got.orig_addr);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, got.common_addr);

    // The test bit is the other flag of that octet, and the count field has 7 bits.
    h.test = EMBED_TRUE;
    h.negative = EMBED_FALSE;
    h.sq = EMBED_FALSE;
    h.count = 127u;
    h.cot = IEC_COT_SPONTANEOUS;
    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_asdu_build_header(buf, EMBED_SIZEOF(buf), &h));
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x83u, buf[2]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_asdu_build_header(buf, 5u, &h));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_asdu_build_header(EMBED_NULL, EMBED_SIZEOF(buf), &h));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_asdu_build_header(buf, EMBED_SIZEOF(buf), EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec_asdu_parse_header(buf, 5u, &got, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec_asdu_parse_header(EMBED_NULL, 6u, &got, EMBED_NULL));
}

// The Information Object Address is three octets, little-endian. Thus it spans 0 .. 16777215.
void test_information_object_address_is_three_octets_little_endian(void)
{
    embed_u8 buf[8];
    TEST_ASSERT_EQUAL_UINT(3u, protocore_iec_put_ioa(buf, EMBED_SIZEOF(buf), 0x123456u));
    TEST_ASSERT_EQUAL_HEX8(0x56u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x34u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x12u, buf[2]);
    TEST_ASSERT_EQUAL_HEX32(0x123456u, protocore_iec_get_ioa(buf));

    TEST_ASSERT_EQUAL_UINT(3u, protocore_iec_put_ioa(buf, EMBED_SIZEOF(buf), 0xFFFFFFu));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFu, protocore_iec_get_ioa(buf));
    // The field has three octets. Thus the higher bits do not go into the buffer.
    TEST_ASSERT_EQUAL_UINT(3u, protocore_iec_put_ioa(buf, EMBED_SIZEOF(buf), 0xAB123456u));
    TEST_ASSERT_EQUAL_HEX32(0x123456u, protocore_iec_get_ioa(buf));

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_put_ioa(buf, 2u, 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_put_ioa(EMBED_NULL, EMBED_SIZEOF(buf), 1u));
}

// --- typed information objects --------------------------------------------------------------------

// M_SP_NA_1: IOA(3) + SIQ(1), the single-point value in bit 1 and the quality flags in bits 5-8.
void test_single_point_object(void)
{
    embed_u8 buf[8];
    embed_u32 ioa = 0;
    embed_bool on = EMBED_FALSE;
    embed_u8 q = 0;

    TEST_ASSERT_EQUAL_UINT(
        4u, protocore_iec_io_build_sp(buf, EMBED_SIZEOF(buf), 100u, EMBED_TRUE, IEC_QUAL_NT | IEC_QUAL_IV));
    TEST_ASSERT_EQUAL_HEX8(0x64u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0xC1u, buf[3]); // NT | IV | SPI
    TEST_ASSERT_TRUE(protocore_iec_io_parse_sp(buf, 4u, &ioa, &on, &q));
    TEST_ASSERT_EQUAL_UINT32(100u, ioa);
    TEST_ASSERT_TRUE(on);
    TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_NT | IEC_QUAL_IV, q);

    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_sp(buf, EMBED_SIZEOF(buf), 1u, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_sp(buf, 4u, EMBED_NULL, &on, EMBED_NULL));
    TEST_ASSERT_FALSE(on);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_sp(buf, 3u, 1u, EMBED_TRUE, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_sp(buf, 3u, &ioa, &on, &q));
}

// M_DP_NA_1: IOA(3) + DIQ(1), the double-point value in bits 1-2 and the quality in bits 5-8. The
// two indeterminate encodings are distinct wire values and must stay distinct.
void test_double_point_object(void)
{
    static const embed_u8 DPI[] = {IEC_DP_INDETERMINATE, IEC_DP_OFF, IEC_DP_ON, IEC_DP_INDETERMINATE_3};
    for (embed_word i = 0; i < EMBED_SIZEOF(DPI) / EMBED_SIZEOF(DPI[0]); i++)
    {
        embed_u8 buf[8];
        embed_u32 ioa = 0;
        embed_u8 got = 0xFF;
        embed_u8 q = 0;
        TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_dp(buf, EMBED_SIZEOF(buf), 7u, DPI[i], IEC_QUAL_BL));
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(IEC_QUAL_BL | DPI[i]), buf[3]);
        TEST_ASSERT_TRUE(protocore_iec_io_parse_dp(buf, 4u, &ioa, &got, &q));
        TEST_ASSERT_EQUAL_UINT32(7u, ioa);
        TEST_ASSERT_EQUAL_UINT8(DPI[i], got);
        TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_BL, q);
    }

    embed_u8 buf[8];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_dp(buf, 3u, 1u, IEC_DP_ON, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_dp(buf, 3u, EMBED_NULL, EMBED_NULL, EMBED_NULL));
}

// M_ME_NC_1: IOA(3) + an IEEE 754 binary32 value, little-endian + QDS(1). 1.0 is sign 0, biased
// exponent 127 (0x7F), zero significand: 0 01111111 0000... = 0x3F800000.
void test_short_float_measured_value(void)
{
    embed_u8 buf[16];
    embed_u32 ioa = 0;
    float v = 0.0f;
    embed_u8 qds = 0;

    TEST_ASSERT_EQUAL_UINT(8u, protocore_iec_io_build_float(buf, EMBED_SIZEOF(buf), 0x010203u, 1.0f, IEC_QUAL_OV));
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, buf[6]);
    TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_OV, buf[7]);

    TEST_ASSERT_TRUE(protocore_iec_io_parse_float(buf, 8u, &ioa, &v, &qds));
    TEST_ASSERT_EQUAL_UINT32(0x010203u, ioa);
    TEST_ASSERT_EQUAL_FLOAT(1.0f, v);
    TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_OV, qds);

    // -2.0 is sign 1, biased exponent 128 (0x80), zero significand: 1 10000000 0000... = 0xC0000000.
    TEST_ASSERT_EQUAL_UINT(8u, protocore_iec_io_build_float(buf, EMBED_SIZEOF(buf), 0u, -2.0f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, buf[6]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_float(buf, 8u, EMBED_NULL, &v, EMBED_NULL));
    TEST_ASSERT_EQUAL_FLOAT(-2.0f, v);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_float(buf, 7u, 0u, 1.0f, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_float(buf, 7u, &ioa, &v, &qds));
}

// M_ME_NB_1: IOA(3) + SVA(2, signed, little-endian) + QDS(1), across the signed 16-bit range.
void test_scaled_measured_value(void)
{
    struct
    {
        embed_i16 value;
        embed_u8 lo;
        embed_u8 hi;
    } static const CASES[] = {
        {0, 0x00, 0x00},   {1, 0x01, 0x00},     {-1, 0xFF, 0xFF},
        {256, 0x00, 0x01}, {32767, 0xFF, 0x7F}, {-32768, 0x00, 0x80},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 buf[8];
        embed_u32 ioa = 0;
        embed_i16 v = 0;
        embed_u8 qds = 0;
        TEST_ASSERT_EQUAL_UINT(6u,
                               protocore_iec_io_build_scaled(buf, EMBED_SIZEOF(buf), 5u, CASES[i].value, IEC_QUAL_SB));
        TEST_ASSERT_EQUAL_HEX8(CASES[i].lo, buf[3]);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].hi, buf[4]);
        TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_SB, buf[5]);
        TEST_ASSERT_TRUE(protocore_iec_io_parse_scaled(buf, 6u, &ioa, &v, &qds));
        TEST_ASSERT_EQUAL_UINT32(5u, ioa);
        TEST_ASSERT_EQUAL_INT16(CASES[i].value, v);
        TEST_ASSERT_EQUAL_HEX8(IEC_QUAL_SB, qds);
    }

    embed_u8 buf[8];
    embed_i16 v = 0;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_scaled(buf, 5u, 0u, 1, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_scaled(buf, 5u, EMBED_NULL, &v, EMBED_NULL));
}

// M_ME_NA_1: the normalized fraction stored as value * 32768 in a signed 16-bit field. Thus +1 has no
// exact encoding and saturates at 32767 while -1 lands exactly on -32768.
void test_normalized_measured_value(void)
{
    embed_u8 buf[8];
    float v = 0.0f;

    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, 0.5f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]); // 0.5 * 32768 = 16384 = 0x4000
    TEST_ASSERT_EQUAL_HEX8(0x40u, buf[4]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_normalized(buf, 6u, EMBED_NULL, &v, EMBED_NULL));
    TEST_ASSERT_EQUAL_FLOAT(0.5f, v);

    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, -1.0f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]); // -1 * 32768 = -32768 = 0x8000
    TEST_ASSERT_EQUAL_HEX8(0x80u, buf[4]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_normalized(buf, 6u, EMBED_NULL, &v, EMBED_NULL));
    TEST_ASSERT_EQUAL_FLOAT(-1.0f, v);

    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, 1.0f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[3]); // saturated to 32767 = 0x7FFF
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, buf[4]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_normalized(buf, 6u, EMBED_NULL, &v, EMBED_NULL));
    TEST_ASSERT_EQUAL_FLOAT(32767.0f / 32768.0f, v);

    // Values beyond the interval clamp to the field and not wrapping through it.
    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, -4.0f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, buf[4]);
    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, 4.0f, 0u));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, buf[4]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_normalized(buf, 5u, 0u, 0.0f, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_normalized(buf, 5u, EMBED_NULL, &v, EMBED_NULL));
}

// M_IT_NA_1: IOA(3) + a signed 32-bit counter, little-endian, then the sequence-notation octet with
// the 5-bit sequence number plus the carry / adjusted / invalid flags.
void test_integrated_totals_counter(void)
{
    embed_u8 buf[16];
    embed_u32 ioa = 0;
    embed_i32 v = 0;
    embed_u8 seq = 0;
    embed_u8 notation = (embed_u8)(IEC_BCR_CY | IEC_BCR_IV | 5u);

    TEST_ASSERT_EQUAL_UINT(8u, protocore_iec_io_build_counter(buf, EMBED_SIZEOF(buf), 9u, 1000, notation));
    TEST_ASSERT_EQUAL_HEX8(0xE8u, buf[3]); // 1000 = 0x000003E8
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[6]);
    TEST_ASSERT_EQUAL_HEX8(0xA5u, buf[7]); // CY | IV | sequence 5

    TEST_ASSERT_TRUE(protocore_iec_io_parse_counter(buf, 8u, &ioa, &v, &seq));
    TEST_ASSERT_EQUAL_UINT32(9u, ioa);
    TEST_ASSERT_EQUAL_INT32(1000, v);
    TEST_ASSERT_EQUAL_HEX8(notation, seq);
    TEST_ASSERT_EQUAL_UINT8(5u, (embed_u8)(seq & IEC_BCR_SQ_MASK));
    TEST_ASSERT_TRUE((seq & IEC_BCR_CY) != 0);
    TEST_ASSERT_TRUE((seq & IEC_BCR_IV) != 0);
    TEST_ASSERT_TRUE((seq & IEC_BCR_CA) == 0);

    TEST_ASSERT_EQUAL_UINT(8u, protocore_iec_io_build_counter(buf, EMBED_SIZEOF(buf), 0u, -1, 0u));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[3]); // two's complement -1
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[6]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_counter(buf, 8u, EMBED_NULL, &v, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(-1, v);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_counter(buf, 7u, 0u, 0, 0u));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_counter(buf, 7u, EMBED_NULL, &v, EMBED_NULL));
}

// C_SC_NA_1 has IOA(3) and SCO(1). Bit 1 of the SCO is the state of the command, and bit 8 is the select/execute flag.
// Thus a select and an execute of the same state are different octets, and select-before-operate has two steps.
void test_single_command_object(void)
{
    embed_u8 buf[8];
    embed_u32 ioa = 0;
    embed_bool on = EMBED_FALSE;
    embed_bool sel = EMBED_FALSE;

    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_sc(buf, EMBED_SIZEOF(buf), 3u, EMBED_TRUE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX8(0x81u, buf[3]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_sc(buf, 4u, &ioa, &on, &sel));
    TEST_ASSERT_EQUAL_UINT32(3u, ioa);
    TEST_ASSERT_TRUE(on);
    TEST_ASSERT_TRUE(sel);

    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_sc(buf, EMBED_SIZEOF(buf), 3u, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[3]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_sc(buf, 4u, EMBED_NULL, &on, &sel));
    TEST_ASSERT_TRUE(on);
    TEST_ASSERT_FALSE(sel);

    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_sc(buf, EMBED_SIZEOF(buf), 3u, EMBED_FALSE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_sc(buf, 3u, 0u, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_sc(buf, 3u, EMBED_NULL, &on, &sel));
}

// C_DC_NA_1: IOA(3) + DCO(1), the 2-bit command state, the 5-bit qualifier of command in bits 3-7,
// and the select/execute flag in bit 8.
void test_double_command_object(void)
{
    embed_u8 buf[8];
    embed_u32 ioa = 0;
    embed_u8 dcs = 0;
    embed_u8 qu = 0;
    embed_bool sel = EMBED_FALSE;

    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_dc(buf, EMBED_SIZEOF(buf), 11u, IEC_DP_ON, 3u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX8(0x8Eu, buf[3]); // S/E | (3 << 2) | 2
    TEST_ASSERT_TRUE(protocore_iec_io_parse_dc(buf, 4u, &ioa, &dcs, &qu, &sel));
    TEST_ASSERT_EQUAL_UINT32(11u, ioa);
    TEST_ASSERT_EQUAL_UINT8(IEC_DP_ON, dcs);
    TEST_ASSERT_EQUAL_UINT8(3u, qu);
    TEST_ASSERT_TRUE(sel);

    // The qualifier has five bits. Thus its largest value fills bits 3-7, and S/E stays 0.
    TEST_ASSERT_EQUAL_UINT(4u, protocore_iec_io_build_dc(buf, EMBED_SIZEOF(buf), 0u, IEC_DP_OFF, 31u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX8(0x7Du, buf[3]);
    TEST_ASSERT_TRUE(protocore_iec_io_parse_dc(buf, 4u, EMBED_NULL, &dcs, &qu, &sel));
    TEST_ASSERT_EQUAL_UINT8(IEC_DP_OFF, dcs);
    TEST_ASSERT_EQUAL_UINT8(31u, qu);
    TEST_ASSERT_FALSE(sel);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_dc(buf, 3u, 0u, IEC_DP_ON, 0u, EMBED_FALSE));
    TEST_ASSERT_FALSE(protocore_iec_io_parse_dc(buf, 3u, EMBED_NULL, &dcs, &qu, &sel));
}

// --- IEC 60870-5-101 FT1.2 link frames ------------------------------------------------------------

// The fixed-length frame is 10 C A CS 16, with the check octet the 8-bit sum of the control and
// address octets.
void test_ft12_fixed_length_frame(void)
{
    embed_u8 buf[16];
    Iec101Frame f;
    embed_word consumed = 0;

    TEST_ASSERT_EQUAL_UINT(5u, protocore_iec101_build_fixed(buf, EMBED_SIZEOF(buf), 0x49u, 0x01u));
    TEST_ASSERT_EQUAL_HEX8(IEC_START_FIXED, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x49u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x4Au, buf[3]); // 0x49 + 0x01
    TEST_ASSERT_EQUAL_HEX8(IEC_STOP, buf[4]);

    TEST_ASSERT_TRUE(protocore_iec101_parse(buf, 5u, &f, &consumed));
    TEST_ASSERT_TRUE(f.fixed);
    TEST_ASSERT_EQUAL_HEX8(0x49u, f.control);
    TEST_ASSERT_EQUAL_HEX8(0x01u, f.addr);
    TEST_ASSERT_NULL(f.asdu);
    TEST_ASSERT_EQUAL_UINT(5u, consumed);

    // The sum wraps at 256. Only that wrap lets large fields give the check octet.
    TEST_ASSERT_EQUAL_UINT(5u, protocore_iec101_build_fixed(buf, EMBED_SIZEOF(buf), 0xFFu, 0x02u));
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[3]);
    TEST_ASSERT_TRUE(protocore_iec101_parse(buf, 5u, &f, EMBED_NULL));

    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_fixed(buf, 4u, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_fixed(EMBED_NULL, EMBED_SIZEOF(buf), 0u, 0u));
}

// The frame of variable length is 68 L L 68 C A <ASDU> CS 16. L counts the octets of the control, the address and the
// ASDU. The check octet is the 8-bit sum of those L octets.
void test_ft12_variable_length_frame(void)
{
    static const embed_u8 ASDU[6] = {0x0D, 0x01, 0x03, 0x00, 0x01, 0x00};
    embed_u8 buf[32];
    Iec101Frame f;
    embed_word consumed = 0;

    embed_word n = protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0x73u, 0x01u, ASDU, EMBED_SIZEOF(ASDU));
    TEST_ASSERT_EQUAL_UINT(6u + 2u + EMBED_SIZEOF(ASDU), n);
    TEST_ASSERT_EQUAL_HEX8(IEC_START_104, buf[0]); // the variable frame shares the 0x68 start octet
    TEST_ASSERT_EQUAL_HEX8(8u, buf[1]);            // L = 2 + 6
    TEST_ASSERT_EQUAL_HEX8(8u, buf[2]);            // repeated. Thus a corrupted length is detectable
    TEST_ASSERT_EQUAL_HEX8(IEC_START_104, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x73u, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[5]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ASDU, buf + 6, EMBED_SIZEOF(ASDU));
    TEST_ASSERT_EQUAL_HEX8(sum8(buf + 4, 8u), buf[12]);
    TEST_ASSERT_EQUAL_HEX8(IEC_STOP, buf[13]);

    TEST_ASSERT_TRUE(protocore_iec101_parse(buf, n, &f, &consumed));
    TEST_ASSERT_FALSE(f.fixed);
    TEST_ASSERT_EQUAL_HEX8(0x73u, f.control);
    TEST_ASSERT_EQUAL_HEX8(0x01u, f.addr);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(ASDU), f.asdu_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ASDU, f.asdu, EMBED_SIZEOF(ASDU));
    TEST_ASSERT_EQUAL_UINT(n, consumed);

    // A variable frame with an empty ASDU is legal. L is 2, and the parse gives no ASDU.
    n = protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0x53u, 0x02u, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_UINT(8u, n);
    TEST_ASSERT_EQUAL_HEX8(2u, buf[1]);
    TEST_ASSERT_TRUE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(0u, f.asdu_len);
    TEST_ASSERT_NULL(f.asdu);
}

// A frame has four parts to check: the second length, the start octet, the stop octet and the checksum. One wrong part
// refuses the frame.
void test_ft12_parse_rejects_corrupted_frames(void)
{
    static const embed_u8 ASDU[4] = {1, 2, 3, 4};
    embed_u8 buf[32];
    Iec101Frame f;
    embed_word n = protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0x73u, 0x01u, ASDU, EMBED_SIZEOF(ASDU));
    TEST_ASSERT_TRUE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));

    embed_u8 saved = buf[2];
    buf[2] = 7u; // the repeated length no longer agrees
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));
    buf[2] = saved;

    saved = buf[3];
    buf[3] = 0x69u;
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));
    buf[3] = saved;

    saved = buf[n - 1u];
    buf[n - 1u] = 0x17u;
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));
    buf[n - 1u] = saved;

    saved = buf[6];
    buf[6] = (embed_u8)(saved ^ 0x01u); // an ASDU octet: the checksum no longer matches
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n, &f, EMBED_NULL));
    buf[6] = saved;

    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n - 1u, &f, EMBED_NULL)); // not fully buffered
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, 0u, &f, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec101_parse(EMBED_NULL, n, &f, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, n, EMBED_NULL, EMBED_NULL));

    // The parse also refuses a frame of fixed length with a wrong check octet or stop octet.
    TEST_ASSERT_EQUAL_UINT(5u, protocore_iec101_build_fixed(buf, EMBED_SIZEOF(buf), 0x49u, 0x01u));
    buf[3] = 0x00u;
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, 5u, &f, EMBED_NULL));
    buf[3] = 0x4Au;
    buf[4] = 0x00u;
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, 5u, &f, EMBED_NULL));

    // A start octet that is neither 0x10 nor 0x68 is not an FT1.2 frame at all.
    buf[0] = 0x11u;
    TEST_ASSERT_FALSE(protocore_iec101_parse(buf, 5u, &f, EMBED_NULL));
}

// L is a single octet counting the control and address octets too. Thus the ASDU cannot exceed 253.
void test_ft12_build_refuses_oversized_or_unbuffered_frames(void)
{
    embed_u8 big[254];
    embed_u8 buf[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));

    TEST_ASSERT_EQUAL_UINT(261u, protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0u, 0u, big, 253u));
    TEST_ASSERT_EQUAL_HEX8(255u, buf[1]);
    TEST_ASSERT_EQUAL_UINT(12u, protocore_iec101_build_variable(buf, 12u, 0u, 0u, big, 4u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_variable(buf, 11u, 0u, 0u, big, 4u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0u, 0u, big, 254u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_variable(EMBED_NULL, EMBED_SIZEOF(buf), 0u, 0u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0u, 0u, EMBED_NULL, 4u));
}

// --- the bounds of each builder and each parser ---------------------------------------------------

// The kinds of builder. Each one gives a whole object, and its length is in BUILT.
#define BUILDERS 13
static const embed_word BUILT[BUILDERS] = {6u, 6u, 6u, 3u, 4u, 8u, 6u, 6u, 8u, 4u, 4u, 4u, 5u};

static embed_word build_one(embed_word which, embed_u8 *buf, embed_word cap)
{
    static const IecAsduHeader HEADER = {.type_id = 1u, .count = 1u, .cot = 3u, .common_addr = 1u};
    switch (which)
    {
    case 0:
        return protocore_iec104_build_s(buf, cap, 1u);
    case 1:
        return protocore_iec104_build_u(buf, cap, 0x07u);
    case 2:
        return protocore_iec_asdu_build_header(buf, cap, &HEADER);
    case 3:
        return protocore_iec_put_ioa(buf, cap, 1u);
    case 4:
        return protocore_iec_io_build_sp(buf, cap, 1u, EMBED_TRUE, 0u);
    case 5:
        return protocore_iec_io_build_float(buf, cap, 1u, 1.0f, 0u);
    case 6:
        return protocore_iec_io_build_scaled(buf, cap, 1u, 1, 0u);
    case 7:
        return protocore_iec_io_build_normalized(buf, cap, 1u, 0.5f, 0u);
    case 8:
        return protocore_iec_io_build_counter(buf, cap, 1u, 1, 0u);
    case 9:
        return protocore_iec_io_build_sc(buf, cap, 1u, EMBED_TRUE, EMBED_FALSE);
    case 10:
        return protocore_iec_io_build_dp(buf, cap, 1u, 1u, 0u);
    case 11:
        return protocore_iec_io_build_dc(buf, cap, 1u, 1u, 0u, EMBED_FALSE);
    default:
        return protocore_iec101_build_fixed(buf, cap, 0x49u, 1u);
    }
}

// Each builder needs a buffer of its whole object. It gives 0 for no buffer and for one octet less.
void test_each_builder_needs_its_whole_object(void)
{
    embed_u8 buf[8];
    for (embed_word which = 0u; which < BUILDERS; which++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, build_one(which, EMBED_NULL, EMBED_SIZEOF(buf)));
        TEST_ASSERT_EQUAL_UINT(0u, build_one(which, buf, BUILT[which] - 1u));
        TEST_ASSERT_EQUAL_UINT(BUILT[which], build_one(which, buf, BUILT[which]));
    }
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_asdu_build_header(buf, EMBED_SIZEOF(buf), EMBED_NULL));
}

// The kinds of object parser, with the octets that each one needs in PARSED.
#define PARSERS 8
static const embed_word PARSED[PARSERS] = {4u, 8u, 6u, 6u, 8u, 4u, 4u, 4u};

// Parses with no place for any result.
static embed_bool parse_one(embed_word which, const embed_u8 *buf, embed_word len)
{
    switch (which)
    {
    case 0:
        return protocore_iec_io_parse_sp(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 1:
        return protocore_iec_io_parse_float(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 2:
        return protocore_iec_io_parse_scaled(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 3:
        return protocore_iec_io_parse_normalized(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 4:
        return protocore_iec_io_parse_counter(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 5:
        return protocore_iec_io_parse_sc(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    case 6:
        return protocore_iec_io_parse_dp(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    default:
        return protocore_iec_io_parse_dc(buf, len, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    }
}

// Each parser needs its whole object, and each place for a result is optional.
void test_each_parser_needs_its_whole_object(void)
{
    static const embed_u8 OBJECT[8] = {0};
    for (embed_word which = 0u; which < PARSERS; which++)
    {
        TEST_ASSERT_FALSE(parse_one(which, EMBED_NULL, EMBED_SIZEOF(OBJECT)));
        TEST_ASSERT_FALSE(parse_one(which, OBJECT, PARSED[which] - 1u));
        TEST_ASSERT_TRUE(parse_one(which, OBJECT, PARSED[which]));
    }
}

// The frame parsers refuse an absent operand, and give a frame with no place for its length.
void test_the_frame_parsers_refuse_an_absent_operand(void)
{
    static const embed_u8 U_FRAME[6] = {IEC_START_104, 4u, 0x07u, 0u, 0u, 0u};
    static const embed_u8 HEADER[6] = {1u, 1u, 3u, 0u, 1u, 0u};
    static const embed_u8 FIXED[5] = {IEC_START_FIXED, 0x49u, 1u, 0x4Au, IEC_STOP};
    static const embed_u8 VARIABLE[8] = {IEC_START_104, 2u, 2u, IEC_START_104, 0x73u, 1u, 0x74u, IEC_STOP};
    Iec104Apci apci;
    IecAsduHeader header;
    Iec101Frame frame;
    TEST_ASSERT_TRUE(protocore_iec104_parse(U_FRAME, EMBED_SIZEOF(U_FRAME), &apci, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(EMBED_NULL, EMBED_SIZEOF(U_FRAME), &apci, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(U_FRAME, EMBED_SIZEOF(U_FRAME), EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec104_parse(U_FRAME, 1u, &apci, EMBED_NULL));

    TEST_ASSERT_TRUE(protocore_iec_asdu_parse_header(HEADER, EMBED_SIZEOF(HEADER), &header, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec_asdu_parse_header(EMBED_NULL, EMBED_SIZEOF(HEADER), &header, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec_asdu_parse_header(HEADER, EMBED_SIZEOF(HEADER), EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec_asdu_parse_header(HEADER, EMBED_SIZEOF(HEADER) - 1u, &header, EMBED_NULL));

    TEST_ASSERT_TRUE(protocore_iec101_parse(FIXED, EMBED_SIZEOF(FIXED), &frame, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_iec101_parse(VARIABLE, EMBED_SIZEOF(VARIABLE), &frame, EMBED_NULL));
    TEST_ASSERT_NULL(frame.asdu);
    TEST_ASSERT_FALSE(protocore_iec101_parse(EMBED_NULL, EMBED_SIZEOF(FIXED), &frame, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_iec101_parse(FIXED, EMBED_SIZEOF(FIXED), EMBED_NULL, EMBED_NULL));
    for (embed_word len = 0u; len < EMBED_SIZEOF(VARIABLE); len++)
    {
        TEST_ASSERT_FALSE(protocore_iec101_parse(VARIABLE, len, &frame, EMBED_NULL));
        TEST_ASSERT_TRUE(len >= EMBED_SIZEOF(FIXED) || !protocore_iec101_parse(FIXED, len, &frame, EMBED_NULL));
    }
}

// Each octet of a variable frame that has one legal value makes the frame wrong with another value.
void test_ft12_each_wrong_octet_is_refused(void)
{
    static const embed_u8 VARIABLE[9] = {IEC_START_104, 3u, 3u, IEC_START_104, 0x73u, 1u, 0x05u, 0x79u, IEC_STOP};
    static const embed_u8 FIXED[5] = {IEC_START_FIXED, 0x49u, 1u, 0x4Au, IEC_STOP};
    embed_u8 bad[EMBED_SIZEOF(VARIABLE)];
    Iec101Frame frame;
    TEST_ASSERT_TRUE(protocore_iec101_parse(VARIABLE, EMBED_SIZEOF(VARIABLE), &frame, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(1u, frame.asdu_len);
    for (embed_word at = 0u; at < EMBED_SIZEOF(VARIABLE); at++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = VARIABLE, .bytes = EMBED_SIZEOF(VARIABLE));
        bad[at] = (embed_u8)(bad[at] ^ 1u);
        TEST_ASSERT_FALSE(protocore_iec101_parse(bad, EMBED_SIZEOF(bad), &frame, EMBED_NULL));
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(FIXED); at++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = FIXED, .bytes = EMBED_SIZEOF(FIXED));
        bad[at] = (embed_u8)(bad[at] ^ 1u);
        TEST_ASSERT_FALSE(protocore_iec101_parse(bad, EMBED_SIZEOF(FIXED), &frame, EMBED_NULL));
    }
    // A length of 1 has no room for the control and the address.
    static const embed_u8 SHORT_LEN[7] = {IEC_START_104, 1u, 1u, IEC_START_104, 0x73u, 0x73u, IEC_STOP};
    TEST_ASSERT_FALSE(protocore_iec101_parse(SHORT_LEN, EMBED_SIZEOF(SHORT_LEN), &frame, EMBED_NULL));
}

// A value past the range of the field takes the end of the range, also where the product passes 32 bits. A NaN has no
// normalized form.
void test_a_normalized_value_is_clamped(void)
{
    static const float VALUE[4] = {1.0f, 1e30f, -1.5f, -1e30f};
    static const embed_u16 WIRE[4] = {0x7FFFu, 0x7FFFu, 0x8000u, 0x8000u};
    embed_u8 buf[6];
    for (embed_word k = 0u; k < 4u; k++)
    {
        TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, VALUE[k], 0u));
        TEST_ASSERT_EQUAL_HEX16(WIRE[k], (embed_u16)(buf[3] | (buf[4] << 8)));
    }
    embed_u32 ioa = 0u;
    float value = 0.0f;
    embed_u8 quality = 0u;
    TEST_ASSERT_EQUAL_UINT(6u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 0x010203u, -2.0f, 0x80u));
    TEST_ASSERT_TRUE(protocore_iec_io_parse_normalized(buf, EMBED_SIZEOF(buf), &ioa, &value, &quality));
    TEST_ASSERT_EQUAL_HEX32(0x010203u, ioa);
    TEST_ASSERT_TRUE(value == -1.0f);
    TEST_ASSERT_EQUAL_HEX8(0x80u, quality);

    float nan = 1e30f;
    nan = nan * nan;
    nan = nan - nan; // infinity less infinity
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec_io_build_normalized(buf, EMBED_SIZEOF(buf), 1u, nan, 0u));
}

// The variable frame builder takes an ASDU of no octets, and refuses a length with no octets behind it.
void test_ft12_builder_operands(void)
{
    embed_u8 buf[8];
    TEST_ASSERT_EQUAL_UINT(8u, protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0x73u, 1u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_iec101_build_variable(buf, EMBED_SIZEOF(buf), 0x73u, 1u, EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_iec101_build_variable(EMBED_NULL, EMBED_SIZEOF(buf), 0x73u, 1u, EMBED_NULL, 0u));
}
