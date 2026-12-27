// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the OCIT-Outstations message codec (services/transportation/ocit/ocit.h).
//
// The OCA publishes the OCIT-O specification, and this tree does not have it. Thus no assertion below
// cites a spec number. These are PROPERTIES of the message that the module documents:
// [message-type:1][object-type:2][instance:2][data-type:1][value...], with the two 16-bit address
// fields big-endian.
//
// The main case is test_message_layout_is_big_endian. Only an object address in two octets can have a
// wrong byte order with no error. With 0x1234 / 0x00FF, a swapped pair reads as a different object
// that looks correct, and not as a parse error. A round-trip test alone does not catch that failure.

#include "services/transportation/ocit/ocit.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// object-type 0x1234 and instance 0x00FF: neither is a palindrome. Thus a swapped octet pair shows.
void test_message_layout_is_big_endian(void)
{
    static const embed_u8 VAL[2] = {0xAB, 0xCD};
    embed_u8 out[16];

    embed_word n = protocore_ocit_build(OCIT_MSG_SET, 0x1234, 0x00FF, OCIT_TYPE_UINT16, VAL, EMBED_SIZEOF(VAL), out,
                                        EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(8u, n); // 6 header octets + 2 value octets

    TEST_ASSERT_EQUAL_HEX8(OCIT_MSG_SET, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x12, out[1]); // object type, high octet first
    TEST_ASSERT_EQUAL_HEX8(0x34, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[3]); // instance, high octet first
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[4]);
    TEST_ASSERT_EQUAL_HEX8(OCIT_TYPE_UINT16, out[5]);
    TEST_ASSERT_EQUAL_HEX8(0xAB, out[6]);
    TEST_ASSERT_EQUAL_HEX8(0xCD, out[7]);
}

// The SET-a-uint16 convenience builds the same message, with the value big-endian too.
void test_set_u16_builds_a_set_message(void)
{
    static const embed_u8 WANT[8] = {OCIT_MSG_SET, 0x00, 0x0A, 0x00, 0x03, OCIT_TYPE_UINT16, 0x12, 0x34};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), protocore_ocit_set_u16(0x000A, 0x0003, 0x1234, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// Every header field and the value survive build then parse.
void test_build_parse_round_trip(void)
{
    static const embed_u8 VAL[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[16];
    OcitMsg m;

    embed_word n = protocore_ocit_build(OCIT_MSG_REPORT, 0xFFFF, 0x8001, OCIT_TYPE_UINT32, VAL, EMBED_SIZEOF(VAL), out,
                                        EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(10u, n);
    TEST_ASSERT_TRUE(protocore_ocit_parse(out, n, &m));
    TEST_ASSERT_EQUAL_HEX8(OCIT_MSG_REPORT, m.msg_type);
    TEST_ASSERT_EQUAL_HEX16(0xFFFF, m.object_type);
    TEST_ASSERT_EQUAL_HEX16(0x8001, m.instance);
    TEST_ASSERT_EQUAL_HEX8(OCIT_TYPE_UINT32, m.data_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(VAL), m.value_len);
    TEST_ASSERT_EQUAL_PTR(out + 6, m.value); // aliases the input, never copied
    TEST_ASSERT_EQUAL_HEX8_ARRAY(VAL, m.value, EMBED_SIZEOF(VAL));
}

// A GET carries no value. Thus the message is the bare six-octet header and there is no value pointer.
void test_get_carries_no_value(void)
{
    embed_u8 out[16];
    OcitMsg m;

    embed_word n =
        protocore_ocit_build(OCIT_MSG_GET, 0x0102, 0x0304, OCIT_TYPE_UINT16, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(6u, n);
    TEST_ASSERT_TRUE(protocore_ocit_parse(out, n, &m));
    TEST_ASSERT_EQUAL_HEX8(OCIT_MSG_GET, m.msg_type);
    TEST_ASSERT_EQUAL_UINT(0u, m.value_len);
    TEST_ASSERT_NULL(m.value);
}

// Fewer than the six header octets is not a message.
void test_parse_refuses_a_short_message(void)
{
    embed_u8 out[16];
    OcitMsg m;
    embed_word n = protocore_ocit_build(OCIT_MSG_GET, 1, 2, OCIT_TYPE_BOOL, EMBED_NULL, 0, out, EMBED_SIZEOF(out));

    for (embed_word shorter = 0; shorter < 6; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_ocit_parse(out, shorter, &m));
    }
    TEST_ASSERT_TRUE(protocore_ocit_parse(out, n, &m));
    TEST_ASSERT_FALSE(protocore_ocit_parse(EMBED_NULL, n, &m));
    TEST_ASSERT_FALSE(protocore_ocit_parse(out, n, EMBED_NULL));
}

// The typed accessor reads a big-endian uint16. It refuses a value with a tag or a length of another
// type. A byte read as a uint16 would be a different signal-group value.
void test_value_u16_is_gated_on_the_data_type(void)
{
    static const embed_u8 TWO[2] = {0x7F, 0xFF};
    static const embed_u8 ONE[1] = {0x7F};
    embed_u8 out[16];
    OcitMsg m;

    TEST_ASSERT_TRUE(protocore_ocit_parse(
        out, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT16, TWO, EMBED_SIZEOF(TWO), out, EMBED_SIZEOF(out)),
        &m));
    TEST_ASSERT_EQUAL_HEX16(0x7FFFu, protocore_ocit_value_u16(&m));

    // right length, wrong tag
    TEST_ASSERT_TRUE(protocore_ocit_parse(
        out, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_OCTETS, TWO, EMBED_SIZEOF(TWO), out, EMBED_SIZEOF(out)),
        &m));
    TEST_ASSERT_EQUAL_HEX16(0u, protocore_ocit_value_u16(&m));

    // right tag, one octet short
    TEST_ASSERT_TRUE(protocore_ocit_parse(
        out, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT16, ONE, EMBED_SIZEOF(ONE), out, EMBED_SIZEOF(out)),
        &m));
    TEST_ASSERT_EQUAL_HEX16(0u, protocore_ocit_value_u16(&m));

    // no value at all, and a null message
    TEST_ASSERT_TRUE(protocore_ocit_parse(
        out, protocore_ocit_build(OCIT_MSG_GET, 1, 1, OCIT_TYPE_UINT16, EMBED_NULL, 0, out, EMBED_SIZEOF(out)), &m));
    TEST_ASSERT_EQUAL_HEX16(0u, protocore_ocit_value_u16(&m));
    TEST_ASSERT_EQUAL_HEX16(0u, protocore_ocit_value_u16(EMBED_NULL));

    // A message that states two octets and gives no value pointer reads as 0.
    m.data_type = OCIT_TYPE_UINT16;
    m.value = EMBED_NULL;
    m.value_len = 2u;
    TEST_ASSERT_EQUAL_HEX16(0u, protocore_ocit_value_u16(&m));
}

// A value of type OCTETS is all the octets after the header, of any length.
void test_octet_string_value_takes_the_remainder(void)
{
    embed_u8 val[64];
    embed_u8 out[128];
    OcitMsg m;
    for (embed_word i = 0; i < EMBED_SIZEOF(val); i++)
    {
        val[i] = (embed_u8)i;
    }

    for (embed_word len = 0; len <= EMBED_SIZEOF(val); len++)
    {
        embed_word n = protocore_ocit_build(OCIT_MSG_REPORT, 5, 6, OCIT_TYPE_OCTETS, len ? val : EMBED_NULL, len, out,
                                            EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_UINT(6u + len, n);
        TEST_ASSERT_TRUE(protocore_ocit_parse(out, n, &m));
        TEST_ASSERT_EQUAL_UINT(len, m.value_len);
        if (len)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(val, m.value, len);
        }
    }
}

// A buffer that cannot hold the whole message produces nothing, and a null value pointer is legal
// only at length zero.
void test_build_bounds(void)
{
    static const embed_u8 VAL[4] = {1, 2, 3, 4};
    embed_u8 out[16];

    TEST_ASSERT_EQUAL_UINT(0u, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT32, VAL, 4, out, 9)); // needs 10
    TEST_ASSERT_EQUAL_UINT(10u, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT32, VAL, 4, out, 10));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT32, VAL, 4, EMBED_NULL, 16));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT32, EMBED_NULL, 4, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ocit_set_u16(1, 1, 0, out, 7)); // needs 8
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ocit_build(OCIT_MSG_SET, 1, 1, OCIT_TYPE_UINT32, VAL, 4, out, 0));
}

// The message-type and data-type codes have to be distinct, or a peer cannot tell a get from a set
// or a bool from a byte.
void test_codes_are_distinct(void)
{
    const embed_u8 MSG[4] = {OCIT_MSG_GET, OCIT_MSG_SET, OCIT_MSG_REPORT, OCIT_MSG_ERROR};
    const embed_u8 TYPE[5] = {OCIT_TYPE_BOOL, OCIT_TYPE_BYTE, OCIT_TYPE_UINT16, OCIT_TYPE_UINT32, OCIT_TYPE_OCTETS};

    for (embed_word a = 0; a < 4; a++)
    {
        for (embed_word b = a + 1; b < 4; b++)
        {
            TEST_ASSERT_NOT_EQUAL(MSG[a], MSG[b]);
        }
    }
    for (embed_word a = 0; a < 5; a++)
    {
        for (embed_word b = a + 1; b < 5; b++)
        {
            TEST_ASSERT_NOT_EQUAL(TYPE[a], TYPE[b]);
        }
    }
}
