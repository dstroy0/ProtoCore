// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The count of a channel switch announcement (IEEE Std 802.11-2020 sec 9.4.2.18 and 9.4.2.52).

#include "network_drivers/datalink/channel_switch/channel_switch.h"

#include <unity.h>

void setUp(void)
{
}

void tearDown(void)
{
}

// An access point on channel 7 sends these two in each beacon, and it never moves. The count of each stays at 10.
void test_a_count_of_ten_is_no_move(void)
{
    static const embed_u8 SWITCH[5] = {37u, 3u, 0u, 3u, 10u};
    static const embed_u8 EXTENDED[6] = {60u, 4u, 0u, 32u, 3u, 10u};

    TEST_ASSERT_FALSE(protocore_channel_switch_due(SWITCH));
    TEST_ASSERT_FALSE(protocore_channel_switch_due(EXTENDED));
}

void test_the_last_counts_are_a_move(void)
{
    embed_u8 announcement[5] = {37u, 3u, 1u, 11u, 0u};
    embed_u8 extended[6] = {60u, 4u, 1u, 81u, 11u, 0u};

    for (unsigned int count = 0u; count < 256u; count++)
    {
        // Explicit casts: the loop holds the count below 256
        announcement[4] = (embed_u8)count;
        extended[5] = (embed_u8)count;
        TEST_ASSERT_EQUAL(count <= 2u, protocore_channel_switch_due(announcement));
        TEST_ASSERT_EQUAL(count <= 2u, protocore_channel_switch_due(extended));
    }
}

// The octet after a short element belongs to the next one. It is no count.
void test_an_element_with_no_count_is_no_move(void)
{
    static const embed_u8 SWITCH[5] = {37u, 2u, 0u, 3u, 0u};
    static const embed_u8 EXTENDED[6] = {60u, 3u, 0u, 32u, 3u, 0u};
    static const embed_u8 EMPTY[2] = {37u, 0u};

    TEST_ASSERT_FALSE(protocore_channel_switch_due(SWITCH));
    TEST_ASSERT_FALSE(protocore_channel_switch_due(EXTENDED));
    TEST_ASSERT_FALSE(protocore_channel_switch_due(EMPTY));
}

void test_another_element_is_no_move(void)
{
    static const embed_u8 RATES[6] = {1u, 4u, 0u, 0u, 0u, 0u};

    TEST_ASSERT_FALSE(protocore_channel_switch_due(RATES));
}
