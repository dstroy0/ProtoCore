// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the selector that levels flash wear (server/storage/wearlevel.h).
//
// No standard publishes a policy that levels wear. Thus every expectation here is category 3: a property that the
// selector must keep, whatever the implementation.
//
// The main case is test_pick_then_mark_levels_the_region_exactly. The module exists to stop the early wear of one block
// by a record that the device writes again and again. The only proof is a count. After k*n writes that pick+mark drive,
// every one of n entries is at exactly k, with an imbalance of zero. A selector that is only "usually fair" still wears
// one entry out first.

#include "server/storage/wearlevel/wearlevel.h"

#include <unity.h>

static embed_u8 wearlevel_work[16]; // the borrow an entry takes; Wearlevel never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_word pick(const embed_u32 *counts, embed_word n)
{
    WearlevelV.args.counts = counts;
    WearlevelV.args.n = n;
    Wearlevel.pick(wearlevel_work);
    return WearlevelV.n_out;
}

static void mark(embed_u32 *counts, embed_word n, embed_word idx)
{
    WearlevelV.args.counts_rw = counts;
    WearlevelV.args.n = n;
    WearlevelV.args.idx = idx;
    Wearlevel.mark(wearlevel_work);
}

static embed_u32 imbalance(const embed_u32 *counts, embed_word n)
{
    WearlevelV.args.counts = counts;
    WearlevelV.args.n = n;
    Wearlevel.imbalance(wearlevel_work);
    return WearlevelV.spread;
}

// The purpose of the policy: a write where pick says, and then a mark of it, spreads the wear perfectly. After 4000
// writes over 8 entries, every entry has exactly 500, and the imbalance is zero. The reason is that pick chooses an
// entry again only when every other entry has the same count.
void test_pick_then_mark_levels_the_region_exactly(void)
{
    embed_u32 counts[8] = {0};
    for (int i = 0; i < 4000; i++)
    {
        mark(counts, 8, pick(counts, 8));
    }
    for (int i = 0; i < 8; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(500u, counts[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(counts, 8));
}

// The same holds from an uneven start: the policy fills the laggards first. Thus the region converges to level, and
// does not keep the head start. The start is 3 + 7 + 1 = 11 writes of wear. With 13 more writes, that is 24 over 3
// entries, which is 8 each.
void test_an_uneven_region_converges_to_level(void)
{
    embed_u32 counts[3] = {3, 7, 1};
    for (int i = 0; i < 13; i++)
    {
        mark(counts, 3, pick(counts, 3));
    }
    TEST_ASSERT_EQUAL_UINT32(8u, counts[0]);
    TEST_ASSERT_EQUAL_UINT32(8u, counts[1]);
    TEST_ASSERT_EQUAL_UINT32(8u, counts[2]);
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(counts, 3));
}

// The chosen entry is the least worn, and a tie goes to the lowest index. Thus the choice is the same on every boot
// from the same table.
void test_pick_is_the_least_worn_slot_and_ties_go_low(void)
{
    static const embed_u32 only_one[1] = {99};
    TEST_ASSERT_EQUAL_size_t(0u, pick(only_one, 1));

    static const embed_u32 last_is_lowest[4] = {5, 5, 5, 1};
    TEST_ASSERT_EQUAL_size_t(3u, pick(last_is_lowest, 4));

    static const embed_u32 first_is_lowest[4] = {1, 5, 5, 5};
    TEST_ASSERT_EQUAL_size_t(0u, pick(first_is_lowest, 4));

    static const embed_u32 middle_is_lowest[5] = {5, 5, 2, 5, 5};
    TEST_ASSERT_EQUAL_size_t(2u, pick(middle_is_lowest, 5));

    static const embed_u32 all_tied[4] = {7, 7, 7, 7};
    TEST_ASSERT_EQUAL_size_t(0u, pick(all_tied, 4));

    static const embed_u32 two_tied_low[4] = {9, 2, 2, 9};
    TEST_ASSERT_EQUAL_size_t(1u, pick(two_tied_low, 4));
}

// The call pick reads the table, and does not change it. Thus two calls give the same entry, and the counts stay the
// same.
void test_pick_does_not_change_the_table(void)
{
    embed_u32 counts[3] = {4, 1, 9};
    TEST_ASSERT_EQUAL_size_t(1u, pick(counts, 3));
    TEST_ASSERT_EQUAL_size_t(1u, pick(counts, 3));
    TEST_ASSERT_EQUAL_UINT32(4u, counts[0]);
    TEST_ASSERT_EQUAL_UINT32(1u, counts[1]);
    TEST_ASSERT_EQUAL_UINT32(9u, counts[2]);
}

// The call mark bumps one entry by one, and leaves the rest alone.
void test_mark_bumps_exactly_one_slot(void)
{
    embed_u32 counts[3] = {0, 0, 0};
    mark(counts, 3, 1);
    TEST_ASSERT_EQUAL_UINT32(0u, counts[0]);
    TEST_ASSERT_EQUAL_UINT32(1u, counts[1]);
    TEST_ASSERT_EQUAL_UINT32(0u, counts[2]);

    mark(counts, 3, 1);
    TEST_ASSERT_EQUAL_UINT32(2u, counts[1]);
}

// A count that reached the 32-bit maximum stays there. A wrap to 0 makes the most worn entry look like the least worn
// one, and the policy then writes to it forever.
void test_a_saturated_count_never_wraps(void)
{
    embed_u32 counts[2] = {0xFFFFFFFEu, 0u};
    mark(counts, 2, 0);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, counts[0]);
    mark(counts, 2, 0);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, counts[0]);
    mark(counts, 2, 0);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, counts[0]);

    // The saturated block is still the most worn. Thus the pick stays on the other one.
    TEST_ASSERT_EQUAL_size_t(1u, pick(counts, 2));
}

// An entry index past the end of the table names nothing. Thus the call bumps nothing.
void test_a_mark_past_the_table_bumps_nothing(void)
{
    embed_u32 counts[2] = {0, 0};
    mark(counts, 2, 2);
    mark(counts, 2, (embed_word)-1);
    TEST_ASSERT_EQUAL_UINT32(0u, counts[0]);
    TEST_ASSERT_EQUAL_UINT32(0u, counts[1]);
}

// The imbalance is the highest count less the lowest. Thus a level region reports 0 and the metric
// grows by exactly what an off-policy write adds.
void test_imbalance_is_the_high_water_mark_less_the_low(void)
{
    embed_u32 counts[4] = {10, 10, 10, 10};
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(counts, 4));

    counts[2] = 13;
    TEST_ASSERT_EQUAL_UINT32(3u, imbalance(counts, 4));

    counts[0] = 4;
    TEST_ASSERT_EQUAL_UINT32(9u, imbalance(counts, 4));

    // A single block has no other block to be out of balance with.
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(counts, 1));

    // The widest possible spread does not overflow into a small number.
    static const embed_u32 extremes[2] = {0u, 0xFFFFFFFFu};
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, imbalance(extremes, 2));

    // The lowest count can come after the first entry.
    static const embed_u32 falling[3] = {9u, 5u, 2u};
    TEST_ASSERT_EQUAL_UINT32(7u, imbalance(falling, 3));
}

// A region with no entries, or no table at all, picks entry 0 and reports no imbalance. It does not follow a null
// pointer.
void test_an_absent_table_is_refused(void)
{
    static const embed_u32 counts[2] = {5, 1};
    TEST_ASSERT_EQUAL_size_t(0u, pick(EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_size_t(0u, pick(counts, 0));
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_UINT32(0u, imbalance(counts, 0));

    mark(EMBED_NULL, 4, 0); // no table to bump
}
