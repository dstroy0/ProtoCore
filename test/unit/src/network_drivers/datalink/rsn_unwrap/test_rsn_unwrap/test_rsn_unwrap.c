// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The AES key unwrap with a key of 128 bits, against the vector of RFC 3394 sec 4.1.

#include "network_drivers/datalink/rsn_unwrap/rsn_unwrap.h"

#include <unity.h>

static const embed_u8 KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
static const embed_u8 PLAIN[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
static const embed_u8 WRAPPED[24] = {0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8,
                                     0xFB, 0x5A, 0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5};

static RsnUnwrapWork s_work;
static embed_u8 s_wrapped[32];
static embed_u8 s_out[24];

void setUp(void)
{
    for (embed_word at = 0u; at < EMBED_SIZEOF(WRAPPED); at++)
    {
        s_wrapped[at] = WRAPPED[at];
    }
}

void tearDown(void)
{
}

void test_the_vector_of_rfc_3394_sec_4_1(void)
{
    TEST_ASSERT_TRUE(protocore_rsn_unwrap(&s_work, KEY, WRAPPED, EMBED_SIZEOF(WRAPPED), s_out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PLAIN, s_out, EMBED_SIZEOF(PLAIN));
}

// RFC 3394 sec 2.2.3.1: a changed octet anywhere makes the integrity check wrong.
void test_a_changed_octet_is_a_refusal_with_no_output(void)
{
    static const embed_u8 zeros[16] = {0u};

    for (embed_word at = 0u; at < EMBED_SIZEOF(WRAPPED); at++)
    {
        s_wrapped[at] ^= 0x80u;
        TEST_ASSERT_FALSE(protocore_rsn_unwrap(&s_work, KEY, s_wrapped, EMBED_SIZEOF(WRAPPED), s_out));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(zeros, s_out, EMBED_SIZEOF(zeros));
        s_wrapped[at] ^= 0x80u;
    }
}

void test_a_length_that_no_wrap_has_is_a_refusal(void)
{
    TEST_ASSERT_FALSE(protocore_rsn_unwrap(&s_work, KEY, s_wrapped, 0u, s_out));
    TEST_ASSERT_FALSE(protocore_rsn_unwrap(&s_work, KEY, s_wrapped, 8u, s_out));
    TEST_ASSERT_FALSE(protocore_rsn_unwrap(&s_work, KEY, s_wrapped, 16u, s_out));
    TEST_ASSERT_FALSE(protocore_rsn_unwrap(&s_work, KEY, s_wrapped, 25u, s_out));
}

void test_the_working_set_holds_no_key_after_the_call(void)
{
    const embed_u8 *const octets = (const embed_u8 *)&s_work;

    TEST_ASSERT_TRUE(protocore_rsn_unwrap(&s_work, KEY, WRAPPED, EMBED_SIZEOF(WRAPPED), s_out));
    for (embed_word at = 0u; at < EMBED_SIZEOF(s_work); at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, octets[at]);
    }
}
