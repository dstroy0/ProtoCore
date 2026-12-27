// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the LRU pool of connection entries (server/net/sockpool/sockpool.h).
//
// No standard governs a pool of entries. Thus every expectation here is PROPERTIES. The main case is
// test_saturated_pool_evicts_in_last_used_order. It drives a full pool through a scripted sequence of touches and
// acquires. At each acquire, it computes the least recently used entry from the table itself, and requires that entry
// to be the recycled one. A pool that recycles a live entry gives a new peer a socket that another connection still
// uses.

#include "server/net/sockpool/sockpool.h"

#include <unity.h>

static embed_u8 sockpool_work[16]; // the borrow an entry takes; Sockpool never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

#define POOL_N 4

static SockSlot g_slots[POOL_N];
static SockPool g_pool;

static void fresh(void)
{
    SockpoolV.init_args.p = &g_pool;
    SockpoolV.init_args.slots = g_slots;
    SockpoolV.init_args.n = POOL_N;
    Sockpool.init(sockpool_work);
}

// Fill every entry, one connection for each entry, at ticks that increase.
static void fill(embed_u32 first_id, embed_u32 first_tick)
{
    for (embed_word i = 0; i < POOL_N; i++)
    {
        embed_word idx = (embed_word)-1;
        SockpoolV.acquire_args.p = &g_pool;
        SockpoolV.acquire_args.id = first_id + (embed_u32)i;
        SockpoolV.acquire_args.now = first_tick + (embed_u32)i;
        SockpoolV.acquire_args.idx = &idx;
        SockpoolV.acquire_args.evicted_id = EMBED_NULL;
        Sockpool.acquire(sockpool_work);
        TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FREE, SockpoolV.acq);
    }
}

void test_init_leaves_every_slot_free(void)
{
    for (embed_word i = 0; i < POOL_N; i++)
    {
        g_slots[i].in_use = EMBED_TRUE;
        g_slots[i].id = 0xDEADBEEFu;
        g_slots[i].last_used = 99u;
    }
    fresh();
    SockpoolV.in_use_args.p = &g_pool;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(0u, SockpoolV.n);
    for (embed_word i = 0; i < POOL_N; i++)
    {
        TEST_ASSERT_FALSE(g_slots[i].in_use);
        TEST_ASSERT_EQUAL_UINT32(0u, g_slots[i].id);
        TEST_ASSERT_EQUAL_UINT32(0u, g_slots[i].last_used);
    }
}

// The pool prefers a free entry to a recycle, and the entries fill in index order.
void test_acquire_takes_free_slots_first(void)
{
    fresh();
    for (embed_word i = 0; i < POOL_N; i++)
    {
        embed_word idx = (embed_word)-1;
        embed_u32 evicted = 0xFFFFFFFFu;
        SockpoolV.acquire_args.p = &g_pool;
        SockpoolV.acquire_args.id = 100u + (embed_u32)i;
        SockpoolV.acquire_args.now = (embed_u32)i;
        SockpoolV.acquire_args.idx = &idx;
        SockpoolV.acquire_args.evicted_id = &evicted;
        Sockpool.acquire(sockpool_work);
        TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FREE, SockpoolV.acq);
        TEST_ASSERT_EQUAL_size_t(i, idx);
        TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, evicted); // Unchanged: the pool evicted nothing.
        SockpoolV.in_use_args.p = &g_pool;
        Sockpool.in_use(sockpool_work);
        TEST_ASSERT_EQUAL_size_t(i + 1u, SockpoolV.n);
    }
}

// The pool recycles the entry with the smallest last_used, and reports its id. Thus the caller can close that socket.
// The test computes it again from the table at every step, and does not assume it.
void test_saturated_pool_evicts_in_last_used_order(void)
{
    fresh();
    fill(100u, 10u); // ids 100..103 at ticks 10..13

    // A scripted mix of refreshes and new connections, which drives the LRU choice around the table.
    static const struct
    {
        embed_u32 touch_idx; // POOL_N means "no touch this round"
        embed_u32 tick;
        embed_u32 new_id;
    } STEP[] = {
        {POOL_N, 20u, 200u}, {2u, 21u, 201u}, {POOL_N, 22u, 202u}, {0u, 23u, 203u},
        {3u, 24u, 204u},     {3u, 25u, 205u}, {POOL_N, 26u, 206u},
    };
    // Every step leaves exactly one oldest entry. Thus the expectation never needs a tie-break rule.

    for (embed_word s = 0; s < EMBED_SIZEOF(STEP) / EMBED_SIZEOF(STEP[0]); s++)
    {
        if (STEP[s].touch_idx < POOL_N)
        {
            SockpoolV.touch_args.p = &g_pool;
            SockpoolV.touch_args.idx = (embed_word)STEP[s].touch_idx;
            SockpoolV.touch_args.now = STEP[s].tick;
            Sockpool.touch(sockpool_work);
        }

        // The least recently used entry, read directly out of the table.
        embed_word want = 0;
        for (embed_word i = 1; i < POOL_N; i++)
        {
            if (g_slots[i].last_used < g_slots[want].last_used)
            {
                want = i;
            }
        }
        embed_u32 want_id = g_slots[want].id;

        embed_word idx = (embed_word)-1;
        embed_u32 evicted = 0u;
        SockpoolV.acquire_args.p = &g_pool;
        SockpoolV.acquire_args.id = STEP[s].new_id;
        SockpoolV.acquire_args.now = STEP[s].tick + 1u;
        SockpoolV.acquire_args.idx = &idx;
        SockpoolV.acquire_args.evicted_id = &evicted;
        Sockpool.acquire(sockpool_work);
        TEST_ASSERT_EQUAL_INT(SOCK_ACQ_RECYCLED, SockpoolV.acq);
        TEST_ASSERT_EQUAL_size_t(want, idx);
        TEST_ASSERT_EQUAL_UINT32(want_id, evicted);
        TEST_ASSERT_EQUAL_UINT32(STEP[s].new_id, g_slots[idx].id);
        TEST_ASSERT_EQUAL_UINT32(STEP[s].tick + 1u, g_slots[idx].last_used);
        SockpoolV.in_use_args.p = &g_pool;
        Sockpool.in_use(sockpool_work);
        TEST_ASSERT_EQUAL_size_t(POOL_N, SockpoolV.n); // a recycle never grows the pool
    }
}

// A touch of an entry moves it out of the eviction path. The previous oldest entry stays, and the next oldest goes.
void test_touch_refreshes_the_lru_position(void)
{
    fresh();
    fill(100u, 10u); // Entry 0 is the oldest at tick 10.

    SockpoolV.touch_args.p = &g_pool;
    SockpoolV.touch_args.idx = 0u;
    SockpoolV.touch_args.now = 50u;
    Sockpool.touch(sockpool_work);

    embed_word idx = (embed_word)-1;
    embed_u32 evicted = 0u;
    SockpoolV.acquire_args.p = &g_pool;
    SockpoolV.acquire_args.id = 900u;
    SockpoolV.acquire_args.now = 51u;
    SockpoolV.acquire_args.idx = &idx;
    SockpoolV.acquire_args.evicted_id = &evicted;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_RECYCLED, SockpoolV.acq);
    TEST_ASSERT_EQUAL_size_t(1u, idx); // Entry 1, tick 11, is now the oldest.
    TEST_ASSERT_EQUAL_UINT32(101u, evicted);
}

// A free entry has no LRU position to refresh. Thus a touch of it does not make it look live.
void test_touch_of_a_free_slot_is_ignored(void)
{
    fresh();
    SockpoolV.touch_args.p = &g_pool;
    SockpoolV.touch_args.idx = 0u;
    SockpoolV.touch_args.now = 77u;
    Sockpool.touch(sockpool_work);
    TEST_ASSERT_EQUAL_UINT32(0u, g_slots[0].last_used);
    TEST_ASSERT_FALSE(g_slots[0].in_use);
    SockpoolV.in_use_args.p = &g_pool;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(0u, SockpoolV.n);
}

// The next acquire takes a released entry as its free entry, before each recycle.
void test_release_returns_a_slot_to_the_free_list(void)
{
    fresh();
    fill(100u, 10u);
    SockpoolV.release_args.p = &g_pool;
    SockpoolV.release_args.idx = 2u;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok);
    SockpoolV.in_use_args.p = &g_pool;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(POOL_N - 1u, SockpoolV.n);

    embed_word idx = (embed_word)-1;
    SockpoolV.acquire_args.p = &g_pool;
    SockpoolV.acquire_args.id = 500u;
    SockpoolV.acquire_args.now = 60u;
    SockpoolV.acquire_args.idx = &idx;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FREE, SockpoolV.acq);
    TEST_ASSERT_EQUAL_size_t(2u, idx);
    SockpoolV.in_use_args.p = &g_pool;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(POOL_N, SockpoolV.n);
}

// A second release, or a release out of range, reports false, and does not corrupt the count.
void test_release_refuses_a_free_or_out_of_range_slot(void)
{
    fresh();
    fill(100u, 10u);
    SockpoolV.release_args.p = &g_pool;
    SockpoolV.release_args.idx = 1u;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok);
    SockpoolV.release_args.p = &g_pool;
    SockpoolV.release_args.idx = 1u;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
    SockpoolV.release_args.p = &g_pool;
    SockpoolV.release_args.idx = POOL_N;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
    SockpoolV.release_args.p = EMBED_NULL;
    SockpoolV.release_args.idx = 0u;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
    SockpoolV.in_use_args.p = &g_pool;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(POOL_N - 1u, SockpoolV.n);
}

// The call find locates a live connection by id, and stops when the pool releases the entry.
void test_find_tracks_the_live_ids(void)
{
    fresh();
    fill(100u, 10u);
    for (embed_u32 i = 0; i < POOL_N; i++)
    {
        embed_word idx = (embed_word)-1;
        SockpoolV.find_args.p = &g_pool;
        SockpoolV.find_args.id = 100u + i;
        SockpoolV.find_args.idx = &idx;
        Sockpool.find(sockpool_work);
        TEST_ASSERT_TRUE(SockpoolV.ok);
        TEST_ASSERT_EQUAL_size_t((embed_word)i, idx);
    }
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 999u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);

    SockpoolV.release_args.p = &g_pool;
    SockpoolV.release_args.idx = 3u;
    Sockpool.release(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok);
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 103u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 102u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok); // The others do not change.
}

// The pool finds a recycled connection at the entry that it took over, and the evicted id is absent.
void test_find_follows_a_recycle(void)
{
    fresh();
    fill(100u, 10u);
    embed_word idx = (embed_word)-1;
    SockpoolV.acquire_args.p = &g_pool;
    SockpoolV.acquire_args.id = 777u;
    SockpoolV.acquire_args.now = 40u;
    SockpoolV.acquire_args.idx = &idx;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_RECYCLED, SockpoolV.acq);
    embed_word found = (embed_word)-1;
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 777u;
    SockpoolV.find_args.idx = &found;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok);
    TEST_ASSERT_EQUAL_size_t(idx, found);
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 100u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
}

// Both out-parameters are optional on the free path and on the recycle path.
void test_out_parameters_are_optional(void)
{
    fresh();
    fill(200u, 5u);
    SockpoolV.acquire_args.p = &g_pool;
    SockpoolV.acquire_args.id = 2u;
    SockpoolV.acquire_args.now = 9u;
    SockpoolV.acquire_args.idx = EMBED_NULL;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_RECYCLED, SockpoolV.acq);
    SockpoolV.find_args.p = &g_pool;
    SockpoolV.find_args.id = 2u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_TRUE(SockpoolV.ok);
}

// A pool with no storage cannot serve anyone, and says so and not writing through a null.
void test_a_pool_with_no_slots_fails_closed(void)
{
    SockPool empty;
    SockpoolV.init_args.p = &empty;
    SockpoolV.init_args.slots = EMBED_NULL;
    SockpoolV.init_args.n = 8u;
    Sockpool.init(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(0u, empty.n);
    SockpoolV.acquire_args.p = &empty;
    SockpoolV.acquire_args.id = 1u;
    SockpoolV.acquire_args.now = 1u;
    SockpoolV.acquire_args.idx = EMBED_NULL;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FAIL, SockpoolV.acq);
    SockpoolV.in_use_args.p = &empty;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(0u, SockpoolV.n);
    SockpoolV.find_args.p = &empty;
    SockpoolV.find_args.id = 1u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);

    SockpoolV.init_args.p = &empty;
    SockpoolV.init_args.slots = g_slots;
    SockpoolV.init_args.n = 0u;
    Sockpool.init(sockpool_work);
    SockpoolV.acquire_args.p = &empty;
    SockpoolV.acquire_args.id = 1u;
    SockpoolV.acquire_args.now = 1u;
    SockpoolV.acquire_args.idx = EMBED_NULL;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FAIL, SockpoolV.acq);

    SockpoolV.acquire_args.p = EMBED_NULL;
    SockpoolV.acquire_args.id = 1u;
    SockpoolV.acquire_args.now = 1u;
    SockpoolV.acquire_args.idx = EMBED_NULL;
    SockpoolV.acquire_args.evicted_id = EMBED_NULL;
    Sockpool.acquire(sockpool_work);
    TEST_ASSERT_EQUAL_INT(SOCK_ACQ_FAIL, SockpoolV.acq);
    SockpoolV.in_use_args.p = EMBED_NULL;
    Sockpool.in_use(sockpool_work);
    TEST_ASSERT_EQUAL_size_t(0u, SockpoolV.n);
    SockpoolV.find_args.p = EMBED_NULL;
    SockpoolV.find_args.id = 1u;
    SockpoolV.find_args.idx = EMBED_NULL;
    Sockpool.find(sockpool_work);
    TEST_ASSERT_FALSE(SockpoolV.ok);
    SockpoolV.init_args.p = EMBED_NULL;
    SockpoolV.init_args.slots = g_slots;
    SockpoolV.init_args.n = POOL_N;
    Sockpool.init(sockpool_work); // must not fault
    SockpoolV.touch_args.p = EMBED_NULL;
    SockpoolV.touch_args.idx = 0u;
    SockpoolV.touch_args.now = 1u;
    Sockpool.touch(sockpool_work);
}

// The number of live entries never exceeds the table, for each mix of operations.
void test_in_use_never_exceeds_the_table(void)
{
    fresh();
    for (embed_u32 k = 0; k < 200u; k++)
    {
        if ((k & 3u) == 3u)
        {
            SockpoolV.release_args.p = &g_pool;
            SockpoolV.release_args.idx = (embed_word)(k % POOL_N);
            Sockpool.release(sockpool_work);
            (void)SockpoolV.ok;
        }
        else
        {
            SockpoolV.acquire_args.p = &g_pool;
            SockpoolV.acquire_args.id = k;
            SockpoolV.acquire_args.now = k;
            SockpoolV.acquire_args.idx = EMBED_NULL;
            SockpoolV.acquire_args.evicted_id = EMBED_NULL;
            Sockpool.acquire(sockpool_work);
            (void)SockpoolV.acq;
        }
        SockpoolV.in_use_args.p = &g_pool;
        Sockpool.in_use(sockpool_work);
        TEST_ASSERT_TRUE(SockpoolV.n <= (embed_word)POOL_N);
    }
}
