// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the LonWorks network-variable codec (services/fieldbus/lonworks/lonworks.h).
//
// Two documents govern this suite, and the project has both:
//
// ```
//   LonTalk Protocol Specification, Echelon Corp (created 1989-1994), the published text of the
//   protocol standardized as ANSI/CEA-709.1 and ISO/IEC 14908-1. Sec 10.2 (p 69), sec 10.4 (p 70-71,
//   "APDU Types and Formats"), sec 10.7 (p 76). http://www.stitcs.com/en/LonWorks/Lontalk%20Protocol%20Spec.pdf
//   LONMARK International SNVT Master List, Version 15 Revision 00, November 2014. SNVT_switch
//   index 95 (p 365-367), SNVT_temp index 39 (p 372). https://www.lonmark.org/wp-content/uploads/2020/01/snvt.pdf
// ```
//
// The main case is test_lontalk_nv_header_is_two_octets. Sec 10.2: a special two byte header tells the presentation
// layer that the APDU is a network variable. Sec 10.4: the APDU header is a single byte. A second byte follows only if
// the header says that network variable information follows.
//
// The form 1dxxxxxx is a network variable message, and 'd' gives the direction: 1 out, 0 in. The other code bits and
// the first data byte make a 14 bit network variable selector.
//
// THREE CASES PIN THE TWO-OCTET HEADER: test_lontalk_nv_header_is_two_octets,
// test_lontalk_parse_reads_the_two_octet_header and test_lontalk_a_poll_response_is_header_only. The
// first octet packs the message bit, the direction bit and the top six selector bits.
//
// Sec 10.4 spends the low six bits of that octet on the selector. Thus LON_MSG_NV_UPDATE (0x80) and LON_MSG_NV_POLL
// (0x81) are not separate message types. The published protocol has no NV poll APDU code at all. Sec 10.7 makes a poll
// a request-response on the same selector. Thus this file asserts only the one bit that sec 10.4 fixes.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/lonworks/lonworks.h"

#include <unity.h>

static embed_u8 lonworks_work[16]; // the borrow an entry takes; Lonworks never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Sec 10.4 destin_type table: "1dxxxxxx a network variable message". Thus bit 7 marks the APDU as a
// network variable message whatever else the octet carries.
//
// The selector is 14 bits. Thus it counts 0 .. 2^14 - 1 = 16383 = 0x3FFF.
void test_lontalk_nv_message_bit_and_selector_width(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x80u, (embed_u8)(LON_MSG_NV_UPDATE & 0x80u));
    TEST_ASSERT_EQUAL_HEX8(0x80u, (embed_u8)(LON_MSG_NV_POLL & 0x80u));
    TEST_ASSERT_EQUAL_HEX16(0x3FFFu, LON_NV_SELECTOR_MAX);
}

// Sec 10.2 and sec 10.4: the network-variable header is two octets. The second holds the low eight
// bits of the selector. The first holds the message bit, the direction bit and the top six. Selector
// 0x1234 = 01 0010 0011 0100 splits as follows:
//
// ```
//   selector >> 8 = 0b010010 = 0x12   into the low six bits of octet 0
//   selector      = 0b00110100 = 0x34 into octet 1
// ```
//
// Thus an update out (d = 1) reads 1 1 010010 = 0xD2, 0x34, and an update in reads 1 0 010010 =
// 0x92, 0x34. This API has no direction argument. Thus the case asserts only the message bit and the
// selector.
void test_lontalk_nv_header_is_two_octets(void)
{
    static const embed_u8 VALUE[3] = {0xAA, 0xBB, 0xCC};
    embed_u8 out[16];

    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 0x1234u;
    LonworksV.build_nv_args.value = VALUE;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(2u + EMBED_SIZEOF(VALUE), LonworksV.n);
    TEST_ASSERT_EQUAL_HEX8(0x80u, (embed_u8)(out[0] & 0x80u));
    TEST_ASSERT_EQUAL_HEX16(0x1234u, (embed_u16)(((embed_u16)(out[0] & 0x3Fu) << 8) | out[1]));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(VALUE, out + 2, EMBED_SIZEOF(VALUE));
}

// The same two-octet header, read back. The octet 0xD2 = 1 1 010010 is a network variable message out, with selector
// bits 13..8, and 0x34 carries bits 7..0. Thus the selector is 0x1234, and every octet after the second is the value.
void test_lontalk_parse_reads_the_two_octet_header(void)
{
    static const embed_u8 PDU[4] = {0xD2, 0x34, 0xAA, 0xBB};
    LonNv nv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&nv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(nv)));

    LonworksV.parse_nv_args.pdu = PDU;
    LonworksV.parse_nv_args.len = EMBED_SIZEOF(PDU);
    LonworksV.parse_nv_args.out = &nv;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_TRUE(LonworksV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, nv.selector);
    TEST_ASSERT_EQUAL_size_t(2u, nv.value_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PDU + 2, nv.value, 2);
}

// Sec 10.7: the response to a network variable poll contains the network variable selector, but no data. Thus a poll
// response is the two-octet header alone. A codec that cannot read one cannot read a poll response.
void test_lontalk_a_poll_response_is_header_only(void)
{
    static const embed_u8 PDU[2] = {0x92, 0x34};
    LonNv nv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&nv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(nv)));

    LonworksV.parse_nv_args.pdu = PDU;
    LonworksV.parse_nv_args.len = EMBED_SIZEOF(PDU);
    LonworksV.parse_nv_args.out = &nv;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_TRUE(LonworksV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, nv.selector);
    TEST_ASSERT_EQUAL_size_t(0u, nv.value_len);
}

// A 14-bit selector cannot carry 0x4000. Thus the build refuses it, and every value it can carry
// survives a build followed by a parse whatever framing the codec uses.
void test_nv_selector_bounds_and_round_trip(void)
{
    embed_u8 out[8];
    LonNv nv;

    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 0x4000u;
    LonworksV.build_nv_args.value = EMBED_NULL;
    LonworksV.build_nv_args.value_len = 0;
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(0u, LonworksV.n);
    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 0xFFFFu;
    LonworksV.build_nv_args.value = EMBED_NULL;
    LonworksV.build_nv_args.value_len = 0;
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(0u, LonworksV.n);

    for (embed_u32 s = 0; s <= LON_NV_SELECTOR_MAX; s++)
    {
        LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
        LonworksV.build_nv_args.selector = (embed_u16)s;
        LonworksV.build_nv_args.value = EMBED_NULL;
        LonworksV.build_nv_args.value_len = 0;
        LonworksV.build_nv_args.out = out;
        LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
        Lonworks.build_nv(lonworks_work);
        embed_word n = LonworksV.n;
        TEST_ASSERT_TRUE(n != 0u);
        LonworksV.parse_nv_args.pdu = out;
        LonworksV.parse_nv_args.len = n;
        LonworksV.parse_nv_args.out = &nv;
        Lonworks.parse_nv(lonworks_work);
        TEST_ASSERT_TRUE(LonworksV.ok);
        TEST_ASSERT_EQUAL_HEX16((embed_u16)s, nv.selector);
    }
}

// The value comes back octet for octet. The length that the build reports is the length that the parse walks. Neither
// depends on where the header ends.
void test_nv_value_round_trip(void)
{
    static const embed_u8 VALUE[5] = {0x00, 0x7F, 0x80, 0xFF, 0x01};
    embed_u8 out[16];
    LonNv nv;

    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 0x2AAAu;
    LonworksV.build_nv_args.value = VALUE;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    embed_word n = LonworksV.n;
    TEST_ASSERT_TRUE(n != 0u);
    LonworksV.parse_nv_args.pdu = out;
    LonworksV.parse_nv_args.len = n;
    LonworksV.parse_nv_args.out = &nv;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_TRUE(LonworksV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x2AAAu, nv.selector);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(VALUE), nv.value_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(VALUE, nv.value, EMBED_SIZEOF(VALUE));
}

// SNVT Master List, SNVT_temp (index 39, size 2, Neuron C unsigned long, Minimum 0, Maximum 65535):
//
// ```
//   "Scaling (A,B,C): 1, -1, -2740"   "Scaled value: 1 * 10^-1 * (Raw + -2740)"   "Resolution: 0.1"
// ```
//
// and the overview, "SNVT_temp represents tenths of a degree Celsius above -274 C".
//
// LonTalk sec 10.4: the APDU keeps any long or quad quantity with the most significant bit on the left. Thus the two
// octets are big-endian.
//
//   Raw 0      -> 0.1 * (0     - 2740) = -274.0
//   Raw 2740   -> 0.1 * (2740  - 2740) =    0.0    2740 = 0x0AB4
//   Raw 65535  -> 0.1 * (65535 - 2740) = 6279.5
//   20.0 C     -> Raw = 20.0 / 0.1 + 2740 = 2940 = 0x0B7C
//   20.1 C     -> Raw = 2941 = 0x0B7D, one count of the published 0.1 resolution
void test_snvt_temp_published_scaling(void)
{
    static const embed_u8 MIN[2] = {0x00, 0x00};
    static const embed_u8 ZERO_C[2] = {0x0A, 0xB4};
    static const embed_u8 MAX[2] = {0xFF, 0xFF};

    LonworksV.snvt_temp_decode_args.in = MIN;
    Lonworks.snvt_temp_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(-274.0, LonworksV.value);
    LonworksV.snvt_temp_decode_args.in = ZERO_C;
    Lonworks.snvt_temp_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(0.0, LonworksV.value);
    LonworksV.snvt_temp_decode_args.in = MAX;
    Lonworks.snvt_temp_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(6279.5, LonworksV.value);

    embed_u8 enc[2];
    LonworksV.snvt_temp_encode_args.celsius = -274.0;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MIN, enc, 2);
    LonworksV.snvt_temp_encode_args.celsius = 0.0;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ZERO_C, enc, 2);
    LonworksV.snvt_temp_encode_args.celsius = 6279.5;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MAX, enc, 2);

    LonworksV.snvt_temp_encode_args.celsius = 20.0;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x0Bu, enc[0]);
    TEST_ASSERT_EQUAL_HEX8(0x7Cu, enc[1]);
    LonworksV.snvt_temp_encode_args.celsius = 20.1;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x7Du, enc[1]);
}

// The published Minimum is 0 and Maximum 65535, which the scaling maps to -274.0 C and 6279.5 C. Thus
// a temperature outside that band has no raw value and stops at the end of the range. Every raw the
// field can hold decodes and re-encodes to itself.
void test_snvt_temp_saturates_at_the_published_bounds(void)
{
    embed_u8 enc[2];
    LonworksV.snvt_temp_encode_args.celsius = -1000.0;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, enc[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, enc[1]);
    LonworksV.snvt_temp_decode_args.in = enc;
    Lonworks.snvt_temp_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(-274.0, LonworksV.value);

    LonworksV.snvt_temp_encode_args.celsius = 1e9;
    LonworksV.snvt_temp_encode_args.out = enc;
    Lonworks.snvt_temp_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, enc[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, enc[1]);
    LonworksV.snvt_temp_decode_args.in = enc;
    Lonworks.snvt_temp_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(6279.5, LonworksV.value);

    for (embed_u32 raw = 0; raw <= 65535u; raw += 271u)
    {
        embed_u8 in[2] = {(embed_u8)(raw >> 8), (embed_u8)raw};
        embed_u8 back[2];
        LonworksV.snvt_temp_decode_args.in = in;
        Lonworks.snvt_temp_decode(lonworks_work);
        LonworksV.snvt_temp_encode_args.celsius = LonworksV.value;
        LonworksV.snvt_temp_encode_args.out = back;
        Lonworks.snvt_temp_encode(lonworks_work);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(in, back, 2);
    }
}

// SNVT Master List, SNVT_switch (index 95, size 2): a structure of value then state. LonTalk sec 10.4
// keeps structure fields left to right, in that order:
//
// ```
//   value  unsigned short, Minimum 0, Maximum 200, "Scaling (A,B,C): 5, -1, 0",
//          "Scaled value: 5 * 10^-1 * (Raw + 0)", "Resolution: 0.5"
//   state  signed short, Minimum -1, Maximum 1, "This field can either be -1 (NULL), 0 (OFF), or
//          1 (ON)", and "A state value of 0xFF indicates the switch value is undefined"
// ```
//
// The Output Network Variable table publishes the two discrete points verbatim: "0  0  off" and
// "200 (0xC8)  1  on".
//
// ```
//   100.0 % -> Raw = 100.0 / 0.5 = 200 = 0xC8
//    50.0 % -> Raw = 100 = 0x64
//     0.5 % -> Raw = 1, one count of the published 0.5 resolution
// ```
void test_snvt_switch_published_states(void)
{
    embed_u8 enc[2];

    LonworksV.snvt_switch_encode_args.percent = 0.0;
    LonworksV.snvt_switch_encode_args.state = 0;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, enc[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, enc[1]);

    LonworksV.snvt_switch_encode_args.percent = 100.0;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xC8u, enc[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, enc[1]);

    LonworksV.snvt_switch_encode_args.percent = 50.0;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x64u, enc[0]);
    LonworksV.snvt_switch_encode_args.percent = 0.5;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x01u, enc[0]);

    double pct = -1.0;
    embed_u8 state = 0xAA;
    LonworksV.snvt_switch_decode_args.in = enc;
    LonworksV.snvt_switch_decode_args.percent = &pct;
    LonworksV.snvt_switch_decode_args.state = &state;
    Lonworks.snvt_switch_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(0.5, pct);
    TEST_ASSERT_EQUAL_HEX8(0x01u, state);

    // -1 in a signed 8-bit field is 0xFF, the published EMBED_NULL state.
    LonworksV.snvt_switch_encode_args.percent = 100.0;
    LonworksV.snvt_switch_encode_args.state = 0xFF;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, enc[1]);
    LonworksV.snvt_switch_decode_args.in = enc;
    LonworksV.snvt_switch_decode_args.percent = EMBED_NULL;
    LonworksV.snvt_switch_decode_args.state = &state;
    Lonworks.snvt_switch_decode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, state);
    LonworksV.snvt_switch_decode_args.in = enc;
    LonworksV.snvt_switch_decode_args.percent = &pct;
    LonworksV.snvt_switch_decode_args.state = EMBED_NULL;
    Lonworks.snvt_switch_decode(lonworks_work);
    TEST_ASSERT_EQUAL_DOUBLE(100.0, pct);
}

// The published Maximum for the value field is 200 (100.0 %). Thus a level past 100 % has no raw
// value and stops there. Every raw in 0..200 decodes and re-encodes to itself.
void test_snvt_switch_clamps_to_the_published_range(void)
{
    embed_u8 enc[2];
    LonworksV.snvt_switch_encode_args.percent = -5.0;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, enc[0]);
    LonworksV.snvt_switch_encode_args.percent = 200.0;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xC8u, enc[0]);
    LonworksV.snvt_switch_encode_args.percent = 100.5;
    LonworksV.snvt_switch_encode_args.state = 1;
    LonworksV.snvt_switch_encode_args.out = enc;
    Lonworks.snvt_switch_encode(lonworks_work);
    TEST_ASSERT_EQUAL_HEX8(0xC8u, enc[0]);

    for (unsigned raw = 0; raw <= 200u; raw++)
    {
        embed_u8 in[2] = {(embed_u8)raw, 1};
        embed_u8 back[2];
        double pct = 0;
        LonworksV.snvt_switch_decode_args.in = in;
        LonworksV.snvt_switch_decode_args.percent = &pct;
        LonworksV.snvt_switch_decode_args.state = EMBED_NULL;
        Lonworks.snvt_switch_decode(lonworks_work);
        LonworksV.snvt_switch_encode_args.percent = pct;
        LonworksV.snvt_switch_encode_args.state = 1;
        LonworksV.snvt_switch_encode_args.out = back;
        Lonworks.snvt_switch_encode(lonworks_work);
        TEST_ASSERT_EQUAL_HEX8(in[0], back[0]);
    }
}

// The builder refuses a buffer one octet short of the PDU, and does not truncate. The call refuses a null on either
// side. A PDU too short to hold the two-octet header of sec 10.4 is not a PDU.
void test_guards(void)
{
    embed_u8 out[8];
    static const embed_u8 VALUE[3] = {1, 2, 3};
    LonNv nv;

    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 1;
    LonworksV.build_nv_args.value = VALUE;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    embed_word n = LonworksV.n;
    TEST_ASSERT_TRUE(n != 0u);
    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 1;
    LonworksV.build_nv_args.value = VALUE;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = n - 1u;
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(0u, LonworksV.n);
    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 1;
    LonworksV.build_nv_args.value = VALUE;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = EMBED_NULL;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(0u, LonworksV.n);
    LonworksV.build_nv_args.msg_code = LON_MSG_NV_UPDATE;
    LonworksV.build_nv_args.selector = 1;
    LonworksV.build_nv_args.value = EMBED_NULL;
    LonworksV.build_nv_args.value_len = EMBED_SIZEOF(VALUE);
    LonworksV.build_nv_args.out = out;
    LonworksV.build_nv_args.cap = EMBED_SIZEOF(out);
    Lonworks.build_nv(lonworks_work);
    TEST_ASSERT_EQUAL_size_t(0u, LonworksV.n);

    LonworksV.parse_nv_args.pdu = out;
    LonworksV.parse_nv_args.len = 1;
    LonworksV.parse_nv_args.out = &nv;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_FALSE(LonworksV.ok);
    LonworksV.parse_nv_args.pdu = EMBED_NULL;
    LonworksV.parse_nv_args.len = n;
    LonworksV.parse_nv_args.out = &nv;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_FALSE(LonworksV.ok);
    LonworksV.parse_nv_args.pdu = out;
    LonworksV.parse_nv_args.len = n;
    LonworksV.parse_nv_args.out = EMBED_NULL;
    Lonworks.parse_nv(lonworks_work);
    TEST_ASSERT_FALSE(LonworksV.ok);
}
